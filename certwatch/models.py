"""Shared data types."""
from __future__ import annotations

from dataclasses import dataclass, field, fields

HIGH, MEDIUM, LOW = "high", "medium", "low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}


@dataclass
class Cert:
    """One certificate from a Certificate Transparency log."""
    id: str                      # source-prefixed, e.g. "crtsh:12345"
    source: str
    names: list[str]
    issuer: str
    not_before: str              # ISO 8601
    not_after: str
    key: str = ""                # e.g. "RSA 2048", when the source provides it
    link: str = ""


@dataclass
class Finding:
    severity: str
    check: str                   # e.g. unexpected-issuer, expiring-soon, lookalike-domain
    target: str                  # hostname or domain the finding is about
    detail: str                  # plain-language explanation
    evidence: str = ""           # issuer, expiry date, record values...
    link: str = ""
    new: bool = True             # not seen in a previous run

    @property
    def key(self) -> str:
        """Stable identity used to tell new findings from ones seen before."""
        return f"{self.check}|{self.target}|{self.evidence}"


FINDING_FIELDS = [f.name for f in fields(Finding)]


def in_scope(name: str, domains: list[str]) -> bool:
    name = name.lower().rstrip(".").removeprefix("*.")
    return any(name == d or name.endswith("." + d) for d in domains)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check, f.target))
