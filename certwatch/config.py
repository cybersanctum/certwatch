"""Load certwatch.yml and fill in defaults."""
from __future__ import annotations

import copy
from pathlib import Path

import yaml

DEFAULTS = {
    "domains": [],
    "expected_issuers": [],
    "source": "crtsh",
    "warn_days": 30,
    "live": {"enabled": True, "max_hosts": 200, "extra_hosts": [], "timeout": 5},
    "lookalikes": {"enabled": True, "tlds": [], "keywords": [], "keyword_days": 30, "allow": []},
    "notify": {"webhook": "", "only_new": True},
}

SAMPLE = """\
# certwatch configuration. Run: certwatch run -c certwatch.yml

# Your registered domains (not subdomains). Subdomains are covered automatically.
domains:
  - example.com

# CAs you actually use. Any certificate from another CA is flagged as unexpected.
# Matching is by name fragment, e.g. "Let's Encrypt", "DigiCert", "Sectigo", "Amazon", "Google Trust".
# Leave empty to skip this check.
expected_issuers: []

# Where to read Certificate Transparency logs: crtsh (no key) or certspotter (optional CERTSPOTTER_API_KEY).
source: crtsh

# Warn when a live certificate expires within this many days.
warn_days: 30

live:
  enabled: true          # TLS check of every hostname found in CT
  max_hosts: 200         # cap per run
  extra_hosts: []        # more hosts to check, e.g. ["vpn.example.com", "mail.example.com:8443"]
  timeout: 5

lookalikes:
  enabled: true          # typo, homoglyph, keyword and TLD variations, checked in DNS
  tlds: []               # extra TLDs to try; empty uses a built-in list
  keywords: []           # brand words to watch in new certificates, e.g. ["example"]
  keyword_days: 30       # how far back to look for those certificates
  allow: []              # domains you own that contain the keyword, so they're not flagged

notify:
  webhook: ""            # Slack/Mattermost/Discord webhook URL, or set CERTWATCH_WEBHOOK
  only_new: true         # only send findings that weren't there last run
"""


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif v is not None:
            out[k] = v
    return out


def load(path: str | Path | None) -> dict:
    data = {}
    if path:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    cfg = _merge(DEFAULTS, data)
    cfg["domains"] = [d.lower().strip().rstrip(".") for d in cfg["domains"] if d]
    return cfg
