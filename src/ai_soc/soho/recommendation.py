# SPDX-License-Identifier: AGPL-3.0-only
"""Tier 1 signed recommendation hints (Contract 8).

Hint only: authenticated, host-bound, expiring, replay-resistant.
Never authorises a block; local re-derivation from evidence is
required downstream and is not performed/trusted here.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

FIELDS = {"schema_version", "recommendation_id", "host_id", "issued_at_utc",
          "expires_at_utc", "rule_id", "evidence_event_ids", "signer_key_id"}
MAX_TTL_SECONDS = 300
MAX_SEEN = 4096

# Injected Ed25519 verifier: (key_id, canonical_bytes, signature) -> bool.
# Contract 11: pinned library or ssh-keygen -Y; absent => fail closed.
Verifier = Callable[[str, bytes, bytes], bool]


class RecommendationError(ValueError):
    pass


def canonical_bytes(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def _ts(v: Any) -> datetime:
    if not isinstance(v, str):
        raise RecommendationError("bad_timestamp")
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise RecommendationError("bad_timestamp") from None
    if dt.tzinfo is None:
        raise RecommendationError("naive_timestamp")
    return dt.astimezone(timezone.utc)


@dataclass
class RecommendationIntake:
    host_id: str
    pinned_key_ids: frozenset[str]
    verify: Verifier | None = None  # None => fail closed
    _seen: dict[str, None] = field(default_factory=dict)

    def accept(self, record: Any, signature: bytes, *, now: datetime) -> dict[str, Any]:
        if self.verify is None:
            raise RecommendationError("no_verifier_fail_closed")
        if not isinstance(record, dict) or set(record) != FIELDS:
            raise RecommendationError("recommendation_not_closed")
        if record["schema_version"] != "1":
            raise RecommendationError("bad_schema_version")
        if record["host_id"] != self.host_id:
            raise RecommendationError("cross_host_hint_refused")
        if not isinstance(record["signer_key_id"], str) \
                or record["signer_key_id"] not in self.pinned_key_ids:
            raise RecommendationError("unpinned_signer")
        issued, expires = _ts(record["issued_at_utc"]), _ts(record["expires_at_utc"])
        if not (issued <= now <= expires) or \
                (expires - issued).total_seconds() > MAX_TTL_SECONDS:
            raise RecommendationError("hint_stale_or_ttl_too_long")
        if not isinstance(record["evidence_event_ids"], list) or \
                not record["evidence_event_ids"] or len(record["evidence_event_ids"]) > 50 \
                or any(not isinstance(x, str) or not x
                       for x in record["evidence_event_ids"]):
            raise RecommendationError("bad_evidence_ids")
        if not isinstance(record["recommendation_id"], str) \
                or not record["recommendation_id"] \
                or not isinstance(record["rule_id"], str) or not record["rule_id"] \
                or not isinstance(signature, (bytes, bytearray)) or not signature \
                or not isinstance(now, datetime) or now.tzinfo is None:
            raise RecommendationError("bad_hint_fields")
        rid = record["recommendation_id"]
        if rid in self._seen:
            raise RecommendationError("replayed_hint_refused")
        try:
            verified = self.verify(record["signer_key_id"],
                                   canonical_bytes(record), bytes(signature))
        except Exception:
            verified = False
        if verified is not True:
            raise RecommendationError("signature_invalid")
        self._seen[rid] = None
        while len(self._seen) > MAX_SEEN:
            self._seen.pop(next(iter(self._seen)))
        return {**record, "hint_only": True, "recommend_only": True,
                "requires_local_rederivation": True, "authorises_block": False}
