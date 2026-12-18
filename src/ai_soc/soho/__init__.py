# SPDX-License-Identifier: AGPL-3.0-only
"""Module 4 SOHO/AI: egress, outbox, collector, hints, alerts."""
from ai_soc.soho.ai_egress import AiTriage, ProviderPin, build_summary
from ai_soc.soho.alerts import daily_digest, render_html_alert, render_text_alert
from ai_soc.soho.collector import CollectorClient
from ai_soc.soho.outbox import Outbox
from ai_soc.soho.recommendation import RecommendationIntake

__all__ = ["AiTriage", "ProviderPin", "build_summary", "CollectorClient",
           "Outbox", "RecommendationIntake", "daily_digest",
           "render_html_alert", "render_text_alert"]
