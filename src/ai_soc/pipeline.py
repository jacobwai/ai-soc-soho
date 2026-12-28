# SPDX-License-Identifier: AGPL-3.0-only
"""The connecting pipeline: ingest -> store -> detect -> incident ->
notify, with audit records for every stage.  Monitor-only: detections
in the block_candidate lane are recorded as recommendations; the
actuator stub raises and no firewall state is ever touched.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

from ai_soc.detect.engine import evaluate_ruleset
from ai_soc.detect.ruleset import Ruleset
from ai_soc.envelope import Envelope
from ai_soc.incidents import Incident, upsert_incident
from ai_soc.notify import DeliveryResult, MultiNotifier
from ai_soc.query import events_since
from ai_soc.storage import Store


class EnforcementDisabled(RuntimeError):
    """Raised by the actuator stub: enforce is NO-GO in the MVP."""


class DisabledActuator:
    """Actuator stub.  Any attempt to apply a block raises loudly."""

    def apply_block(self, *args, **kwargs):
        raise EnforcementDisabled(
            "enforce_no_go: actuator not implemented; monitor-only MVP")

    def remove_block(self, *args, **kwargs):
        raise EnforcementDisabled(
            "enforce_no_go: no blocks exist to remove in monitor-only MVP")


@dataclass
class PipelineResult:
    ingested: int = 0
    duplicates: int = 0
    quarantined: int = 0
    detections: int = 0
    incidents: list[Incident] = field(default_factory=list)
    deliveries: list[DeliveryResult] = field(default_factory=list)

    def summary(self) -> dict:
        return {"ingested": self.ingested, "duplicates": self.duplicates,
                "quarantined": self.quarantined,
                "detections": self.detections,
                "incidents": [i.incident_id for i in self.incidents],
                "incidents_created": sum(1 for i in self.incidents if i.created),
                "deliveries": [{"channel": d.channel, "status": d.status,
                                 "destination": d.destination}
                                for d in self.deliveries],
                "enforce": "NO-GO"}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Pipeline:
    def __init__(self, store: Store, ruleset: Ruleset, *,
                 notifier: MultiNotifier | None = None,
                 actuator: DisabledActuator | None = None) -> None:
        self.store = store
        self.ruleset = ruleset
        self.notifier = notifier or MultiNotifier(())
        self.actuator = actuator or DisabledActuator()

    def process(self, envelopes: Iterable[Envelope], *,
                quarantined_lines: Iterable[str] = (),
                source_id: str = "linux.pipeline",
                now_utc: str | None = None) -> PipelineResult:
        now_utc = now_utc or _now()
        result = PipelineResult()
        batch = list(envelopes)
        for env in batch:
            if self.store.add_event(env):
                result.ingested += 1
            else:
                result.duplicates += 1
        for line in quarantined_lines:
            self.store.add_quarantine(source_id, "unparseable", line, now_utc)
            result.quarantined += 1
        if not batch:
            return result
        # Detect over stored history covering the widest rule window
        # before the earliest new event, so bursts split across
        # batches/cursors still fire exactly once per cooldown.
        earliest = min(e.data["observed_at_utc"] for e in batch)
        since_dt = datetime.strptime(earliest, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc) - timedelta(
            seconds=self.ruleset.max_window_seconds)
        history = events_since(
            self.store, since_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
        detections = evaluate_ruleset(self.ruleset, history)
        result.detections = len(detections)
        for det in detections:
            incident = upsert_incident(self.store, det, now_utc=now_utc)
            result.incidents.append(incident)
            self.store.audit(now_utc, "pipeline", "detection", {
                "rule_id": det.rule_id, "lane": det.lane,
                "lane_reason": det.lane_reason,
                "incident_id": incident.incident_id,
                "event_count": det.event_count,
                "block_eligible": det.block_eligible,
                "action": "alert_only_no_block_applied",
            })
            if incident.created:
                for delivery in self.notifier.send(incident):
                    self.store.record_delivery(
                        delivery.delivery_id, delivery.incident_id,
                        delivery.channel, delivery.destination,
                        delivery.status, delivery.detail, now_utc)
                    result.deliveries.append(delivery)
        return result
