# SPDX-License-Identifier: AGPL-3.0-only
"""P0 source registry + health/loss degradation (Contracts 2, 4)."""
from __future__ import annotations

from dataclasses import dataclass, field

STATES = {"enforce", "monitor", "partial", "unsupported", "disabled",
          "inaccessible", "lossy"}


@dataclass(frozen=True)
class SourceEntry:
    source_id: str
    platform: str
    producer: str
    prerequisites: tuple[str, ...]
    install_changes: tuple[str, ...]
    fields: tuple[str, ...]
    peer_trust_class: str
    probe: str
    loss_signal: str
    state: str = "monitor"

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError(f"bad_state:{self.state}")
        if self.peer_trust_class not in ("unforgeable", "forgeable", "inferred"):
            raise ValueError("bad_peer_trust_class")
        if not self.probe or not self.loss_signal:
            raise ValueError("probe_and_loss_signal_required")


@dataclass
class SourceHealth:
    entry: SourceEntry
    healthy: bool = True
    health_generation: int = 0
    alerts: list[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        return self.entry.state if self.healthy else "lossy"

    @property
    def recommend_only(self) -> bool:
        """Loss degrades dependent rules to recommend-only + alert (C4)."""
        return not self.healthy

    def record_loss(self, loss_code: str) -> None:
        if self.healthy:
            self.healthy = False
            self.health_generation += 1
            self.alerts.append(f"lossy_source:{self.entry.source_id}:{loss_code}")

    def record_probe_ok(self) -> None:
        if not self.healthy:
            self.healthy = True
            self.health_generation += 1
            self.alerts.append(f"source_recovered:{self.entry.source_id}")
