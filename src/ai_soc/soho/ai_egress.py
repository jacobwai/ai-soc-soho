# SPDX-License-Identifier: AGPL-3.0-only
"""AI egress closed allowlist + pinned provider client (Contract 10).

AI is off by default and recommend-only (G1): output is schema-validated,
labelled untrusted, and can never become policy/approval input. Egress
tier is the only tier with outbound network; transport is injected and
the default transport refuses (no network in this module/tests).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from ai_soc.envelope import Envelope

SUMMARY_FIELDS = {"schema_version", "host_token", "key_epoch", "platform",
                  "window_start_utc", "window_end_utc", "event_count",
                  "event_type_counts", "outcome_counts", "source_counts",
                  "severity_counts", "user_tokens", "peer_ips",
                  "cited_event_ids"}
RESPONSE_FIELDS = {"summary", "cited_event_ids", "recommendation", "confidence"}
RECOMMENDATIONS = {"none", "monitor", "human_review", "recommend_block"}
MAX_SUMMARY_BYTES = 16384
MAX_RESPONSE_BYTES = 16384
MAX_CITED = 50
_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_TOKEN_RE = re.compile(r"^[a-z_]+:[0-9a-f]{32}$")


class EgressError(ValueError):
    pass


def tokenise(kind: str, value: str, key: bytes, epoch: int) -> str:
    """Per-install keyed HMAC token, domain-separated (Contract 10)."""
    if not key or len(key) < 16:
        raise EgressError("token_key_too_short")
    mac = hmac.new(key, f"ai-soc/v1/{kind}/epoch{epoch}\0{value}".encode(),
                   hashlib.sha256).hexdigest()
    return f"{kind}:{mac[:32]}"


def build_summary(events: list[Envelope], *, token_key: bytes, key_epoch: int = 1,
                  include_peer_ips: bool = False) -> dict[str, Any]:
    """Closed field+value allowlist summary. Raw logs, command lines,
    process, tags, raw_ref, actor/target names never egress."""
    if not events:
        raise EgressError("no_events")
    hosts = {e.data["host_id"] for e in events}
    if len(hosts) != 1:
        raise EgressError("mixed_hosts")
    users = sorted({u for e in events
                    for u in (e.data.get("actor_user"), e.data.get("target_user")) if u})
    summary: dict[str, Any] = {
        "schema_version": "1",
        "host_token": tokenise("host", hosts.pop(), token_key, key_epoch),
        "key_epoch": key_epoch,
        "platform": events[0].data["platform"],
        "window_start_utc": min(e.data["observed_at_utc"] for e in events),
        "window_end_utc": max(e.data["observed_at_utc"] for e in events),
        "event_count": len(events),
        "event_type_counts": dict(sorted(Counter(e.event_type for e in events).items())),
        "outcome_counts": dict(sorted(Counter(e.data["outcome"] for e in events).items())),
        "source_counts": dict(sorted(Counter(e.data["source_id"] for e in events).items())),
        "severity_counts": dict(sorted(Counter(
            e.data.get("severity") if e.data.get("severity") in _SEVERITIES else "info"
            for e in events).items())),
        "user_tokens": [tokenise("user", u, token_key, key_epoch) for u in users],
        "peer_ips": sorted({e.peer_ip for e in events if e.peer_ip})
                    if include_peer_ips else [],
        "cited_event_ids": [e.event_id for e in events[:MAX_CITED]],
    }
    validate_summary(summary)
    return summary


def validate_summary(s: Any) -> dict[str, Any]:
    if not isinstance(s, dict) or set(s) != SUMMARY_FIELDS:
        raise EgressError("summary_not_closed")
    if s["schema_version"] != "1" or s["platform"] not in ("linux", "macos", "windows"):
        raise EgressError("summary_bad_value")
    if not _TOKEN_RE.match(str(s["host_token"])) or \
            any(not _TOKEN_RE.match(str(t)) for t in s["user_tokens"]):
        raise EgressError("summary_bad_token")
    for k in ("event_type_counts", "outcome_counts", "source_counts", "severity_counts"):
        if not isinstance(s[k], dict) or any(
                not isinstance(v, int) or v < 0 for v in s[k].values()):
            raise EgressError(f"summary_bad_counts:{k}")
    if len(json.dumps(s, sort_keys=True).encode()) > MAX_SUMMARY_BYTES:
        raise EgressError("summary_too_large")
    return s


@dataclass(frozen=True)
class ProviderPin:
    """Protected-tier pin; editable JSON must not set URL/model (C10).
    Rotation only via signed protected-config change (caller verifies)."""
    provider_id: str
    url: str
    model: str
    credential_reference: str = ""  # name only, never the secret
    pin_epoch: int = 1

    def __post_init__(self) -> None:
        u = urlparse(self.url)
        if u.scheme != "https" or not u.hostname or u.username or u.password:
            raise EgressError("pin_must_be_https_no_userinfo")


@dataclass(frozen=True)
class TransportResponse:
    status: int
    body: bytes
    location: str | None = None


# transport(url, body_bytes, timeout_s, credential_reference) -> response
Transport = Callable[[str, bytes, float, str], TransportResponse]


def _refusing_transport(url: str, body: bytes, timeout: float,
                        credential_reference: str) -> TransportResponse:
    raise EgressError("network_disabled_no_transport_injected")


@dataclass
class AiTriage:
    """Recommend-only triage. enabled=False (default) => deterministic
    fallback, zero transport calls, full function with AI off."""
    pin: ProviderPin | None = None
    enabled: bool = False
    transport: Transport = field(default=_refusing_transport)
    max_calls_per_day: int = 20
    max_bytes_per_day: int = 262144
    timeout_s: float = 30.0
    _calls: int = field(default=0, init=False)
    _bytes: int = field(default=0, init=False)

    def triage(self, summary: dict[str, Any]) -> dict[str, Any]:
        validate_summary(summary)
        if not self.enabled:
            return self._fallback(summary, "ai_disabled")
        if self.pin is None:
            raise EgressError("ai_enabled_without_pin")
        payload = json.dumps(
            {"model": self.pin.model,
             "untrusted_incident_summary": summary,
             "instruction": "Summarise only; cited ids must come from summary; "
                            "recommendation is advisory."},
            sort_keys=True).encode()
        if self._calls >= self.max_calls_per_day or \
                self._bytes + len(payload) > self.max_bytes_per_day:
            return self._fallback(summary, "ai_budget_exhausted")
        self._calls += 1
        self._bytes += len(payload)
        resp = self.transport(self.pin.url, payload, self.timeout_s,
                              self.pin.credential_reference)
        if 300 <= resp.status < 400:
            raise EgressError("redirect_refused")  # cross-host or any (C10)
        if resp.status != 200:
            return self._fallback(summary, f"provider_status_{resp.status}")
        if len(resp.body) > MAX_RESPONSE_BYTES:
            raise EgressError("response_too_large")
        return self._validate_response(resp.body, summary)

    def _fallback(self, summary: dict[str, Any], reason: str) -> dict[str, Any]:
        return {"summary": f"{summary['event_count']} events: "
                           f"{summary['event_type_counts']}",
                "cited_event_ids": list(summary["cited_event_ids"]),
                "recommendation": "human_review", "confidence": "low",
                "untrusted": True, "ai_used": False, "fallback_reason": reason,
                "recommend_only": True}

    def _validate_response(self, body: bytes, summary: dict[str, Any]) -> dict[str, Any]:
        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise EgressError("response_not_json") from None
        if not isinstance(data, dict) or set(data) != RESPONSE_FIELDS:
            raise EgressError("response_not_closed")
        if not isinstance(data["summary"], str) or len(data["summary"]) > 4000:
            raise EgressError("response_bad_summary")
        if data["recommendation"] not in RECOMMENDATIONS:
            raise EgressError("response_bad_recommendation")
        if data["confidence"] not in ("low", "medium", "high"):
            raise EgressError("response_bad_confidence")
        cited = data["cited_event_ids"]
        if not isinstance(cited, list) or len(cited) > MAX_CITED or \
                not set(cited) <= set(summary["cited_event_ids"]):
            raise EgressError("response_cited_unknown_event")
        return {**data, "untrusted": True, "ai_used": True,
                "recommend_only": True}
