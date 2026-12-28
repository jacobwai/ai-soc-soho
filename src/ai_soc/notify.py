# SPDX-License-Identifier: AGPL-3.0-only
"""Notification delivery for the monitor MVP: console and file only.

No network listener is opened and no outbound webhook/email is sent by
this module; those destinations are protected-tier configuration and
remain unimplemented (recorded as skipped, never silently dropped).
Every attempt is recorded in the deliveries table by the pipeline.
Alert text goes through the existing escaped renderer, so attacker
controlled usernames/peers cannot inject terminal controls or markup.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ai_soc.incidents import Incident
from ai_soc.soho.alerts import render_text_alert


@dataclass(frozen=True)
class DeliveryResult:
    channel: str
    destination: str
    status: str          # delivered | failed | skipped
    detail: str
    incident_id: str | None = None

    @property
    def delivery_id(self) -> str:
        seed = f"{self.incident_id}|{self.channel}|{self.destination}|{self.detail}"
        return "dlv-" + hashlib.sha256(seed.encode()).hexdigest()[:20]


def incident_alert_text(inc: Incident) -> str:
    group = ", ".join(f"{k}={v}" for k, v in sorted(inc.group.items()))
    lines = [
        f"incident: {inc.incident_id}",
        f"rule: {inc.rule_id} severity={inc.severity} score={inc.score}",
        f"lane: {inc.lane} ({inc.lane_reason}) block_eligible={inc.block_eligible}",
        f"group: {group}",
        f"events: {inc.event_count} first={inc.first_seen_utc} last={inc.last_seen_utc}",
        "action: monitor-only; no block was applied (enforce NO-GO)",
    ]
    return render_text_alert(inc.title, lines)


class Notifier(Protocol):
    def send(self, inc: Incident) -> DeliveryResult: ...


@dataclass
class ConsoleNotifier:
    stream: object = None   # file-like; defaults to print via pipeline capture
    channel: str = "console"
    destination: str = "stdout"
    sent: list[str] = field(default_factory=list)

    def send(self, inc: Incident) -> DeliveryResult:
        text = incident_alert_text(inc)
        self.sent.append(text)
        if self.stream is not None:
            self.stream.write(text)
        return DeliveryResult(self.channel, self.destination, "delivered",
                              "console", inc.incident_id)


@dataclass
class FileNotifier:
    path: Path
    channel: str = "file"

    @property
    def destination(self) -> str:
        return str(self.path)

    def send(self, inc: Incident) -> DeliveryResult:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(incident_alert_text(inc))
        except OSError as exc:
            return DeliveryResult(self.channel, self.destination, "failed",
                                  f"os_error:{exc.strerror or exc}",
                                  inc.incident_id)
        return DeliveryResult(self.channel, self.destination, "delivered",
                              "appended", inc.incident_id)


@dataclass
class DisabledNotifier:
    """Webhook/email placeholder: explicit skip, recorded, never sent."""
    channel: str = "webhook"
    destination: str = "disabled"

    def send(self, inc: Incident) -> DeliveryResult:
        return DeliveryResult(self.channel, self.destination, "skipped",
                              "not_implemented_protected_tier", inc.incident_id)


@dataclass
class MultiNotifier:
    notifiers: tuple = ()

    def send(self, inc: Incident) -> list[DeliveryResult]:
        results = []
        for notifier in self.notifiers:
            try:
                results.append(notifier.send(inc))
            except Exception as exc:  # delivery failure must not kill ingest
                results.append(DeliveryResult(
                    getattr(notifier, "channel", "unknown"),
                    getattr(notifier, "destination", "unknown"),
                    "failed", f"{type(exc).__name__}", inc.incident_id))
        return results
