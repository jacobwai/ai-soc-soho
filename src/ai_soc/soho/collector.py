# SPDX-License-Identifier: AGPL-3.0-only
"""SOHO Tier 1 collector client: enrolment, flush, gaps (C8/C9).

Transport injected; default refuses. Collector recommends only;
local policy/actuator authorise. Revoked/unenrolled => no flush,
summaries stay in bounded outbox.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from ai_soc.soho.ai_egress import Transport, TransportResponse, _refusing_transport
from ai_soc.soho.outbox import Outbox
from ai_soc.soho.recommendation import RecommendationIntake


class CollectorError(RuntimeError):
    pass


@dataclass
class CollectorClient:
    host_id: str
    collector_url: str  # protected-tier pin, https only (checked below)
    outbox: Outbox
    transport: Transport = field(default=_refusing_transport)
    credential_reference: str = ""
    enrolled: bool = False
    revoked: bool = False
    timeout_s: float = 30.0

    def __post_init__(self) -> None:
        from urllib.parse import urlparse
        if not isinstance(self.host_id, str) or not self.host_id \
                or not isinstance(self.collector_url, str) \
                or not isinstance(self.credential_reference, str) \
                or not isinstance(self.enrolled, bool) \
                or not isinstance(self.revoked, bool):
            raise CollectorError("bad_collector_fields")
        u = urlparse(self.collector_url)
        if u.scheme != "https" or not u.hostname or u.username or u.password \
                or u.fragment:
            raise CollectorError("collector_url_must_be_https_pin")

    def enrol(self) -> None:
        if self.revoked:
            raise CollectorError("revoked_reenrol_requires_local_admin")
        self.enrolled = True

    def revoke(self) -> None:
        self.revoked, self.enrolled = True, False

    def flush(self, limit: int = 50) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise CollectorError("bad_flush_limit")
        if not self.enrolled or self.revoked:
            return {"sent": 0, "reason": "not_enrolled_or_revoked",
                    **self.outbox.stats()}
        sent = 0
        for item in self.outbox.pending(limit):
            body = json.dumps({"host_id": self.host_id,
                               "message_id": item["message_id"],
                               "seq": item["seq"],
                               "summary": item["summary"]},
                              sort_keys=True).encode()
            try:
                resp: TransportResponse = self.transport(
                    self.collector_url, body, self.timeout_s,
                    self.credential_reference)
            except Exception:
                break  # store-and-forward: keep spool, retry later
            if not isinstance(getattr(resp, "status", None), int):
                break
            if 300 <= resp.status < 400:
                raise CollectorError("redirect_refused")
            if resp.status != 200:
                break  # store-and-forward: keep spool, retry later
            sent += 1
            # Deletion only on authenticated ack (Outbox.ack), not on 200.
        return {"sent_unacked": sent, **self.outbox.stats()}

    def intake_hint(self, intake: RecommendationIntake, record: Any,
                    signature: bytes, *, now: datetime) -> dict[str, Any]:
        if self.revoked:
            raise CollectorError("revoked_collector_hints_refused")
        return intake.accept(record, signature, now=now)
