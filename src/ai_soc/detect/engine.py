# SPDX-License-Identifier: AGPL-3.0-only
"""Event-time detection engine with separate alert / block lanes.

Fixes D1 and D3:

* D1 -- forgeable/inferred evidence can raise an *alert* incident.  It
  can never become a block candidate.  A ``block_candidate`` rule whose
  evidence is not wholly block-eligible is downgraded to ``alert`` with
  an explicit reason, rather than silently producing nothing.
* D3 -- counting windows use each event's observed (event) time.  The
  120-second apply-time freshness gate in ``Envelope.is_fresh`` is not
  applied here, so a 600-second rule really counts 600 seconds and
  historical replay works.  Freshness remains a separate gate before
  any future enforcement action.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from ai_soc.envelope import Envelope, _ts
from ai_soc.rules import is_block_eligible
from .ruleset import DetectionRule, Ruleset

FUTURE_TOLERANCE_SECONDS = 2


@dataclass(frozen=True)
class Detection:
    rule_id: str
    title: str
    severity: str
    score: int
    lane: str                 # effective lane: alert | block_candidate
    requested_lane: str
    lane_reason: str
    group: tuple[tuple[str, str], ...]
    evidence_event_ids: tuple[str, ...]
    event_count: int
    first_seen_utc: str
    last_seen_utc: str
    window_seconds: int
    cooldown_seconds: int
    block_eligible: bool
    description: str = ""
    mitre_attack: tuple[str, ...] = ()

    @property
    def group_dict(self) -> dict[str, str]:
        return dict(self.group)

    @property
    def fingerprint(self) -> str:
        group = ",".join(f"{k}={v}" for k, v in self.group)
        return f"{self.rule_id}|{group}"


def _observed(env: Envelope) -> datetime:
    return _ts(env.data["observed_at_utc"], "observed_at_utc")


def _group_value(env: Envelope, field: str) -> str:
    net = env.data.get("network") or {}
    if field == "peer_ip":
        value = net.get("peer_ip")
    elif field == "local_port":
        value = net.get("local_port")
    else:
        value = env.data.get(field)
    return "unknown" if value is None or value == "" else str(value)


def _matches(rule: DetectionRule, env: Envelope) -> bool:
    return env.event_type in rule.event_types and (
        not rule.outcomes or env.data.get("outcome") in rule.outcomes)


def evaluate_ruleset(ruleset: Ruleset, events: Iterable[Envelope], *,
                     evaluation_time: datetime | None = None) -> list[Detection]:
    """Evaluate enabled rules over deduped events in event time.

    One detection is emitted when a group's sliding window first reaches
    threshold; further events for that group are suppressed until the
    rule cooldown has elapsed since the detection's last evidence time.
    That is what turns a 50-event SSH burst into one incident, not 46.
    """
    # Dedupe by source record and by event id; deterministic order.
    unique: dict[str, Envelope] = {}
    seen_records: set[tuple] = set()
    for env in events:
        if env.event_id in unique:
            continue
        record = env.dedupe_key
        # source_record_id may be None; only dedupe real record ids.
        if record[2] is not None:
            if record in seen_records:
                continue
            seen_records.add(record)
        unique[env.event_id] = env
    ordered = sorted(unique.values(), key=lambda e: (_observed(e), e.event_id))

    detections: list[Detection] = []
    for rule in ruleset.enabled_rules:
        groups: dict[tuple[tuple[str, str], ...], list[Envelope]] = {}
        for env in ordered:
            if not _matches(rule, env):
                continue
            if evaluation_time is not None:
                # Only a sanity bound against far-future event times.
                # Historical events are deliberately not freshness-gated.
                if _observed(env) > evaluation_time + timedelta(
                        seconds=FUTURE_TOLERANCE_SECONDS):
                    continue
            group = tuple((f, _group_value(env, f)) for f in rule.group_by)
            groups.setdefault(group, []).append(env)
        for group in sorted(groups):
            evs = groups[group]
            window: list[Envelope] = []
            suppress_until: datetime | None = None
            index = 0
            while index < len(evs):
                env = evs[index]
                index += 1
                now = _observed(env)
                cutoff = now - timedelta(seconds=rule.window_seconds)
                window = [e for e in window if _observed(e) > cutoff]
                window.append(env)
                if len(window) < rule.threshold:
                    continue
                if suppress_until is not None and now < suppress_until:
                    continue
                # Extend evidence over the rest of this burst segment
                # (within cooldown) so the incident count reflects the
                # whole burst -- 50 failures, one incident, count 50 --
                # instead of stopping at the threshold crossing.
                segment_end = now + timedelta(seconds=rule.cooldown_seconds)
                extra = []
                while index < len(evs) and _observed(evs[index]) <= segment_end:
                    extra.append(evs[index])
                    index += 1
                evidence = tuple(window) + tuple(extra)
                if extra:
                    now = _observed(extra[-1])
                eligible = all(is_block_eligible(e) for e in evidence)
                if rule.lane == "block_candidate" and eligible:
                    lane, reason = "block_candidate", "all_evidence_block_eligible"
                elif rule.lane == "block_candidate":
                    lane = "alert"
                    reason = "downgraded_evidence_not_block_eligible"
                else:
                    lane, reason = "alert", "alert_lane_rule"
                detections.append(Detection(
                    rule_id=rule.rule_id, title=rule.title,
                    severity=rule.severity, score=rule.score,
                    lane=lane, requested_lane=rule.lane, lane_reason=reason,
                    group=group,
                    evidence_event_ids=tuple(e.event_id for e in evidence),
                    event_count=len(evidence),
                    first_seen_utc=evidence[0].data["observed_at_utc"],
                    last_seen_utc=evidence[-1].data["observed_at_utc"],
                    window_seconds=rule.window_seconds,
                    cooldown_seconds=rule.cooldown_seconds,
                    block_eligible=eligible,
                    description=rule.description,
                    mitre_attack=rule.mitre_attack,
                ))
                suppress_until = now + timedelta(seconds=rule.cooldown_seconds)
                window = []
    detections.sort(key=lambda d: (d.last_seen_utc, d.rule_id, d.fingerprint))
    return detections


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
