"""Read certificates from Certificate Transparency (CT) logs.

Every publicly trusted certificate must be logged in CT, so these searches show
every certificate any CA has issued for your domains, whether your team asked for
it or not. Two free sources are supported:

  crtsh        crt.sh, no key needed, can be slow for large domains
  certspotter  SSLMate Cert Spotter API, optional key (CERTSPOTTER_API_KEY), includes key size
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta, timezone

import requests

from .models import Cert

UA = {"User-Agent": "certwatch (+https://github.com/cybersanctum/certwatch)"}


def _get_json(url: str, params, headers=None, timeout: int = 90, retries: int = 3):
    for attempt in range(retries):
        try:
            r = requests.get(url, params=params, headers={**UA, **(headers or {})}, timeout=timeout)
            if r.status_code in (429, 502, 503, 504):
                raise requests.HTTPError(f"HTTP {r.status_code}", response=r)
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError):
            if attempt == retries - 1:
                raise
            time.sleep(5 * (attempt + 1))      # crt.sh is often busy; back off and retry


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clean_names(names) -> list[str]:
    return sorted({n.strip().lower().rstrip(".") for n in names if n and n.strip()})


# ------------------------------------------------------------------ crt.sh

def _crtsh_rows_to_certs(rows: list[dict]) -> list[Cert]:
    certs: dict[str, Cert] = {}
    for row in rows or []:
        cid = f"crtsh:{row.get('id')}"
        names = (row.get("name_value") or "").split("\n") + [row.get("common_name") or ""]
        certs[cid] = Cert(
            id=cid, source="crtsh", names=_clean_names(names),
            issuer=row.get("issuer_name") or "", not_before=row.get("not_before") or "",
            not_after=row.get("not_after") or "", link=f"https://crt.sh/?id={row.get('id')}")
    return list(certs.values())


def crtsh(domain: str, timeout: int = 90) -> list[Cert]:
    """Current (unexpired) certificates for a domain and all its subdomains."""
    rows = []
    for q in (domain, f"%.{domain}"):      # apex, then every subdomain
        rows += _get_json("https://crt.sh/", {"q": q, "output": "json", "exclude": "expired"},
                          timeout=timeout) or []
    return _crtsh_rows_to_certs(rows)


def crtsh_keyword(keyword: str, days: int = 30, timeout: int = 120) -> list[Cert]:
    """Recent certificates whose names contain a keyword (used for look-alike detection)."""
    rows = _get_json("https://crt.sh/", {"q": f"%{keyword}%", "output": "json", "exclude": "expired"},
                     timeout=timeout) or []
    since = _now() - timedelta(days=days)
    certs = _crtsh_rows_to_certs(rows)
    return [c for c in certs if (_parse_time(c.not_before) or _now()) >= since]


# ------------------------------------------------------------- Cert Spotter

def _certspotter_items_to_certs(items: list[dict]) -> list[Cert]:
    out = []
    now = _now()
    for it in items or []:
        not_after = _parse_time(it.get("not_after", ""))
        if not_after and not_after < now:
            continue                          # only certificates that are still valid
        issuer = it.get("issuer") or {}
        pub = it.get("pubkey") or {}
        key = ""
        if pub.get("type"):
            size = pub.get("bit_length") or ""
            key = f"{pub['type'].upper()} {size}".strip()
        out.append(Cert(
            id=f"certspotter:{it.get('id')}", source="certspotter",
            names=_clean_names(it.get("dns_names") or []),
            issuer=issuer.get("friendly_name") or issuer.get("name") or "",
            not_before=it.get("not_before", ""), not_after=it.get("not_after", ""), key=key,
            link=f"https://sslmate.com/certspotter/?domain={(it.get('dns_names') or [''])[0]}"))
    return out


def certspotter(domain: str, max_pages: int = 50, timeout: int = 60) -> list[Cert]:
    key = os.environ.get("CERTSPOTTER_API_KEY")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    certs: list[Cert] = []
    after = ""
    for _ in range(max_pages):
        params = [("domain", domain), ("include_subdomains", "true"),
                  ("expand", "dns_names"), ("expand", "issuer"), ("expand", "pubkey")]
        if after:
            params.append(("after", after))
        items = _get_json("https://api.certspotter.com/v1/issuances", params, headers, timeout) or []
        if not items:
            break
        certs += _certspotter_items_to_certs(items)
        after = str(items[-1].get("id", ""))
    return certs


SOURCES = {"crtsh": crtsh, "certspotter": certspotter}
