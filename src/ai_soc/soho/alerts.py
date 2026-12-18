# SPDX-License-Identifier: AGPL-3.0-only
"""Escaped alert/digest rendering (Contracts 1, 10).

Log/AI text is untrusted: HTML-escaped, ANSI/control stripped, no
remote images, no clickable attacker URLs in HTML output.
"""
from __future__ import annotations

import html
import re
from typing import Any

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_URL = re.compile(r"https?://\S+", re.IGNORECASE)


def clean_text(text: Any, limit: int = 2000) -> str:
    s = _ANSI.sub("", str(text))
    s = _CONTROL.sub("", s)
    return s[:limit]


def render_text_alert(title: str, lines: list[str]) -> str:
    body = "\n".join(f"- {clean_text(l)}" for l in lines[:50])
    return f"[ai-soc] {clean_text(title, 200)}\n{body}\n"


def render_html_alert(title: str, lines: list[str],
                      ai_summary: str | None = None) -> str:
    items = "".join(
        f"<li>{html.escape(_URL.sub('[url removed]', clean_text(l)))}</li>"
        for l in lines[:50])
    ai = ""
    if ai_summary is not None:
        ai = ("<p><em>Untrusted AI summary (advisory only):</em> "
              f"{html.escape(_URL.sub('[url removed]', clean_text(ai_summary, 4000)))}</p>")
    return (f"<h2>{html.escape(clean_text(title, 200))}</h2>"
            f"<ul>{items}</ul>{ai}")


def daily_digest(summary: dict[str, Any], ai_result: dict[str, Any] | None = None) -> str:
    lines = [f"events: {summary['event_count']}",
             f"types: {summary['event_type_counts']}",
             f"outcomes: {summary['outcome_counts']}"]
    if ai_result is not None:
        lines.append(f"AI (untrusted, recommend-only): {ai_result['summary']} "
                     f"[{ai_result['recommendation']}]")
    return render_text_alert("daily digest", lines)
