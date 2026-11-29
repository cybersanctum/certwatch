"""Write findings as CSV, JSON and a standalone HTML report, plus a hostname inventory."""
from __future__ import annotations

import csv
import html
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .models import FINDING_FIELDS, Finding


def write_csv(findings: list[Finding], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FINDING_FIELDS)
        w.writeheader()
        w.writerows(asdict(f) for f in findings)


def write_json(findings: list[Finding], path: Path) -> None:
    path.write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")


def write_inventory(inv: dict[str, dict], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["hostname", "certificates", "issuers", "latest_expiry"])
        for host in sorted(inv):
            item = inv[host]
            w.writerow([host, item["certificates"], " | ".join(sorted(item["issuers"])), item["latest_expiry"]])


_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;color:#1d1d1f}
h1{font-size:1.4rem;margin:0 0 .25rem}.meta{color:#666;margin-bottom:1.25rem}
.tiles{display:flex;gap:.75rem;margin-bottom:1.5rem;flex-wrap:wrap}
.tile{border:1px solid #ddd;border-radius:8px;padding:.6rem 1rem;min-width:7rem}.tile b{display:block;font-size:1.5rem}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #eee;padding:.45rem .5rem;text-align:left;vertical-align:top}
th{background:#fafafa;position:sticky;top:0}td.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
.sev{font-weight:600;text-transform:uppercase;font-size:11px;padding:2px 6px;border-radius:4px}
.high{background:#fde2e1;color:#a4161a}.medium{background:#fff1d6;color:#8a5a00}.low{background:#e8eef9;color:#2b4c8c}
.new{font-size:11px;font-weight:600;color:#0a7d32;margin-left:.3rem}
"""


def write_html(findings: list[Finding], path: Path, domains: list[str], hosts_seen: int) -> None:
    esc = html.escape
    sev = Counter(f.severity for f in findings)
    new = sum(f.new for f in findings)

    def link(f: Finding) -> str:
        return f" <a href='{esc(f.link)}' target='_blank' rel='noopener'>view</a>" if f.link else ""

    rows = "\n".join(
        f"<tr><td><span class='sev {esc(f.severity)}'>{esc(f.severity)}</span>"
        f"{'<span class=new>NEW</span>' if f.new else ''}</td>"
        f"<td>{esc(f.check)}</td><td class='mono'>{esc(f.target)}</td>"
        f"<td>{esc(f.detail)}</td><td class='mono'>{esc(f.evidence)}{link(f)}</td></tr>"
        for f in findings) or "<tr><td colspan='5'>No findings.</td></tr>"
    tiles = "".join(f"<div class='tile'><b>{sev.get(s, 0)}</b>{s}</div>" for s in ("high", "medium", "low"))
    tiles += f"<div class='tile'><b>{new}</b>new</div><div class='tile'><b>{hosts_seen}</b>hostnames in CT</div>"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    path.write_text(f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>certwatch report</title><style>{_CSS}</style></head><body>
<h1>Certificate and domain report</h1>
<div class="meta">{esc(', '.join(domains))} · generated {now} by certwatch</div>
<div class="tiles">{tiles}</div>
<table><thead><tr><th>Severity</th><th>Check</th><th>Target</th><th>What it means</th><th>Evidence</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>""", encoding="utf-8")
