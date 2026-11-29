"""Send a short summary to a chat webhook (Slack, Mattermost, Discord-compatible, etc.)."""
from __future__ import annotations

import requests

from .models import Finding


def summary_text(findings: list[Finding], domains: list[str], limit: int = 10) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in ("high", "medium", "low")}
    lines = [f"certwatch: {len(findings)} findings for {', '.join(domains)} "
             f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']})"]
    for f in [f for f in findings if f.severity != "low"][:limit]:
        lines.append(f"• [{f.severity.upper()}] {f.check}: {f.target} ({f.evidence})")
    return "\n".join(lines)


def send_webhook(url: str, findings: list[Finding], domains: list[str]) -> bool:
    text = summary_text(findings, domains)
    # "text" works for Slack and Mattermost; "content" for Discord
    r = requests.post(url, json={"text": text, "content": text}, timeout=15)
    return r.ok
