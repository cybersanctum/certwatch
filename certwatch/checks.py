"""Turn CT, live and DNS results into findings."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .live import LiveResult
from .models import HIGH, LOW, MEDIUM, Cert, Finding, in_scope

WEAK_HASHES = {"md5", "sha1"}
MIN_BITS = {"RSA": 2048, "DSA": 2048, "EC": 256, "ECDSA": 256}


def _issuer_expected(issuer: str, expected: list[str]) -> bool:
    low = issuer.lower()
    return any(e.lower() in low for e in expected)


def _weak_key(key: str) -> bool:
    m = re.match(r"(RSA|DSA|EC|ECDSA)\s+(\d+)", key or "", re.I)
    return bool(m) and int(m.group(2)) < MIN_BITS[m.group(1).upper()]


def check_ct(certs: list[Cert], domains: list[str], expected_issuers: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for c in certs:
        mine = [n for n in c.names if in_scope(n, domains)]
        if not mine:
            continue
        target = mine[0] if len(mine) == 1 else f"{mine[0]} (+{len(mine) - 1} more)"
        if expected_issuers and not _issuer_expected(c.issuer, expected_issuers):
            out.append(Finding(HIGH, "unexpected-issuer", target,
                               "Certificate issued by a CA that isn't on your approved list. "
                               "Could be shadow IT, a vendor, or a mis-issued certificate.",
                               c.issuer, c.link))
        if _weak_key(c.key):
            out.append(Finding(MEDIUM, "weak-key", target, "Certificate uses a key that is too short.",
                               c.key, c.link))
    return out


def new_certificates(certs: list[Cert], domains: list[str], seen_ids: set[str]) -> list[Finding]:
    out = []
    for c in certs:
        mine = [n for n in c.names if in_scope(n, domains)]
        if mine and c.id not in seen_ids:
            wildcard = any(n.startswith("*.") for n in mine)
            out.append(Finding(LOW, "new-certificate", ", ".join(mine[:5]) + (" ..." if len(mine) > 5 else ""),
                               "New certificate since the last run" + (" (wildcard)" if wildcard else "") + ".",
                               f"{c.issuer} | valid until {c.not_after[:10]}", c.link))
    return out


def check_live(results: list[LiveResult], warn_days: int = 30, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    out: list[Finding] = []
    for r in results:
        if not r.reachable:
            continue
        target = r.host if r.port == 443 else f"{r.host}:{r.port}"
        if r.not_after:
            days = (r.not_after - now).days
            date = r.not_after.strftime("%Y-%m-%d")
            if r.not_after <= now:
                out.append(Finding(HIGH, "expired", target, "The certificate this host serves has expired.",
                                   f"expired {date}"))
            elif days <= warn_days:
                sev = HIGH if days <= 7 else MEDIUM
                out.append(Finding(sev, "expiring-soon", target,
                                   f"Certificate expires in {days} day{'s' if days != 1 else ''}.",
                                   f"expires {date}"))
        if not r.trusted and "expired" not in r.error.lower():
            detail = "Browsers won't trust this certificate"
            if r.self_signed:
                detail += " (it's self-signed)"
            out.append(Finding(HIGH, "untrusted-certificate", target, detail + ".", r.error))
        if r.key_bits and _weak_key(r.key):
            out.append(Finding(MEDIUM, "weak-key", target, "Certificate uses a key that is too short.", r.key))
        if r.signature_hash.lower() in WEAK_HASHES:
            out.append(Finding(MEDIUM, "weak-signature", target,
                               "Certificate is signed with a broken hash algorithm.", r.signature_hash))
    return out


def check_lookalikes(registered: dict[str, dict]) -> list[Finding]:
    out = []
    for name, info in registered.items():
        mx = info.get("mx") or []
        sev = HIGH if mx else MEDIUM
        detail = f"Look-alike domain ({info.get('technique')}) is registered"
        detail += " and can receive email." if mx else "."
        evidence = "; ".join(filter(None, [f"A {','.join(info.get('a') or [])}" if info.get("a") else "",
                                           f"MX {','.join(mx)}" if mx else ""])) or "exists, no A/MX"
        out.append(Finding(sev, "lookalike-domain", name, detail, evidence))
    return out


def check_lookalike_certs(certs: list[Cert], domains: list[str], allow: list[str] | None = None) -> list[Finding]:
    """Recent certificates containing your brand keyword on domains you don't own."""
    allow = [a.lower() for a in allow or []]
    out, seen = [], set()
    for c in certs:
        foreign = [n for n in c.names if not in_scope(n, domains) and not in_scope(n, allow)]
        for name in foreign[:3]:
            if name in seen:
                continue
            seen.add(name)
            out.append(Finding(HIGH, "lookalike-certificate", name,
                               "A certificate was just issued for a domain containing your brand name. "
                               "Phishing sites often get one right before going live.",
                               f"{c.issuer} | issued {c.not_before[:10]}", c.link))
    return out


def inventory(certs: list[Cert], domains: list[str]) -> dict[str, dict]:
    """Every in-scope hostname seen in CT, with certificate count and issuers."""
    inv: dict[str, dict] = {}
    for c in certs:
        for n in c.names:
            if in_scope(n, domains):
                item = inv.setdefault(n, {"certificates": 0, "issuers": set(), "latest_expiry": ""})
                item["certificates"] += 1
                item["issuers"].add(c.issuer)
                item["latest_expiry"] = max(item["latest_expiry"], c.not_after)
    return inv
