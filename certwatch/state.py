"""Remember what earlier runs saw, so scheduled runs can alert only on what's new."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class State:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.cert_ids: set[str] = set()
        self.finding_keys: set[str] = set()
        self.first_run = True
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.cert_ids = set(data.get("cert_ids", []))
            self.finding_keys = set(data.get("finding_keys", []))
            self.first_run = False

    def save(self, cert_ids: set[str], finding_keys: set[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({
            "last_run": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "cert_ids": sorted(self.cert_ids | cert_ids),
            # keep only findings still present, so a problem that comes back is reported again
            "finding_keys": sorted(finding_keys),
        }, indent=1), encoding="utf-8")
