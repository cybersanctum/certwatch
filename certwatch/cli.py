"""certwatch command line.

  certwatch init                                  # write a sample certwatch.yml
  certwatch run -c certwatch.yml                  # full scan from a config file
  certwatch run -d example.com                    # full scan, no config file
  certwatch check example.com mail.example.com    # live certificate check only
  certwatch lookalikes -d example.com --resolve   # look-alike domains only
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, checks, config, ct, live, lookalike
from .models import SEVERITY_ORDER, sort_findings
from .notify import send_webhook
from .report import write_csv, write_html, write_inventory, write_json
from .state import State


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def cmd_init(a) -> int:
    path = Path(a.path)
    if path.exists() and not a.force:
        log(f"{path} already exists (use --force to overwrite)")
        return 1
    path.write_text(config.SAMPLE, encoding="utf-8")
    log(f"wrote {path}. Edit the domains list, then run: certwatch run -c {path}")
    return 0


def _apply_cli(cfg: dict, a) -> dict:
    if a.domain:
        cfg["domains"] = [d.lower().strip().rstrip(".") for d in a.domain]
    if a.issuer:
        cfg["expected_issuers"] = a.issuer
    if a.source:
        cfg["source"] = a.source
    if a.warn_days is not None:
        cfg["warn_days"] = a.warn_days
    if a.no_live:
        cfg["live"]["enabled"] = False
    if a.no_lookalikes:
        cfg["lookalikes"]["enabled"] = False
    if a.keyword:
        cfg["lookalikes"]["keywords"] = a.keyword
    if a.webhook:
        cfg["notify"]["webhook"] = a.webhook
    cfg["notify"]["webhook"] = cfg["notify"]["webhook"] or os.environ.get("CERTWATCH_WEBHOOK", "")
    return cfg


def cmd_run(a) -> int:
    cfg = _apply_cli(config.load(a.config), a)
    domains = cfg["domains"]
    if not domains:
        log("no domains: pass -d example.com or set domains in the config file (certwatch init)")
        return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    state = State(out / "state.json")
    findings = []

    # 1. Certificate Transparency
    certs = []
    fetch = ct.SOURCES[cfg["source"]]
    for d in domains:
        log(f"[ct] {cfg['source']}: {d}")
        try:
            got = fetch(d)
            certs += got
            log(f"     {len(got)} current certificates")
        except Exception as exc:       # one failing domain shouldn't stop the run
            log(f"     failed: {type(exc).__name__}: {exc}")
    findings += checks.check_ct(certs, domains, cfg["expected_issuers"])
    if state.first_run:
        log("[ct] first run: saving a baseline, new-certificate alerts start next run")
    else:
        findings += checks.new_certificates(certs, domains, state.cert_ids)
    inv = checks.inventory(certs, domains)

    # 2. Live TLS checks
    if cfg["live"]["enabled"]:
        hosts = [h for h in sorted(inv) if not h.startswith("*.")]
        hosts = list(dict.fromkeys(cfg["live"]["extra_hosts"] + hosts))[: cfg["live"]["max_hosts"]]
        if not hosts:
            hosts = list(domains)
        log(f"[live] checking {len(hosts)} hosts")
        results = live.check_many(hosts, timeout=cfg["live"]["timeout"])
        log(f"       {sum(r.reachable for r in results)} reachable")
        findings += checks.check_live(results, cfg["warn_days"])

    # 3. Look-alike domains
    lk = cfg["lookalikes"]
    if lk["enabled"]:
        for d in domains:
            candidates = lookalike.generate(d, lk["tlds"] or None)
            log(f"[lookalikes] {d}: checking {len(candidates)} variations in DNS")
            registered = lookalike.find_registered(candidates)
            log(f"             {len(registered)} registered")
            findings += checks.check_lookalikes(registered)
        for kw in lk["keywords"]:
            log(f"[lookalikes] new certificates containing '{kw}' (last {lk['keyword_days']} days)")
            try:
                kcerts = ct.crtsh_keyword(kw, lk["keyword_days"])
                findings += checks.check_lookalike_certs(kcerts, domains, lk["allow"])
            except Exception as exc:
                log(f"             failed: {type(exc).__name__}: {exc}")

    # 4. New vs. seen, reports, state
    for f in findings:
        f.new = f.key not in state.finding_keys
    findings = sort_findings(findings)
    write_csv(findings, out / "findings.csv")
    write_json(findings, out / "findings.json")
    write_inventory(inv, out / "inventory.csv")
    write_html(findings, out / "report.html", domains, len(inv))
    state.save({c.id for c in certs}, {f.key for f in findings})

    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    new = sum(f.new for f in findings)
    log(f"\n{len(findings)} findings ({new} new): high {counts['high']}, medium {counts['medium']}, "
        f"low {counts['low']} -> {out / 'report.html'}")

    # 5. Notify
    url = cfg["notify"]["webhook"]
    to_send = [f for f in findings if f.new] if cfg["notify"]["only_new"] else findings
    if url and to_send:
        ok = send_webhook(url, to_send, domains)
        log("[notify] webhook sent" if ok else "[notify] webhook failed")

    if a.fail_on and any(SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[a.fail_on] for f in findings):
        return 3
    return 0


def cmd_check(a) -> int:
    results = live.check_many(a.hosts, timeout=a.timeout)
    findings = {f.target: f for f in checks.check_live(results, a.warn_days)}
    for r in results:
        target = r.host if r.port == 443 else f"{r.host}:{r.port}"
        if not r.reachable:
            print(f"{target:40} unreachable  {r.error}")
            continue
        exp = r.not_after.strftime("%Y-%m-%d") if r.not_after else "?"
        status = "OK" if r.trusted else "UNTRUSTED"
        print(f"{target:40} {status:10} expires {exp}  {r.key:16} {r.signature_hash:8} {r.issuer}")
    problems = checks.check_live(results, a.warn_days)
    for f in problems:
        print(f"  [{f.severity.upper()}] {f.check}: {f.target} - {f.detail} ({f.evidence})")
    return 3 if any(f.severity == "high" for f in problems) else 0


def cmd_lookalikes(a) -> int:
    for d in a.domain:
        candidates = lookalike.generate(d, a.tld or None)
        if not a.resolve:
            for name, tech in sorted(candidates.items()):
                print(f"{name}\t{tech}")
            log(f"{len(candidates)} variations of {d} (add --resolve to check which exist)")
            continue
        registered = lookalike.find_registered(candidates)
        for f in sort_findings(checks.check_lookalikes(registered)):
            print(f"[{f.severity.upper():6}] {f.target:40} {f.evidence}")
        log(f"{len(registered)} of {len(candidates)} variations of {d} are registered")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="certwatch",
                                description="Watch your domains' certificates and spot look-alike domains.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="write a sample certwatch.yml")
    i.add_argument("path", nargs="?", default="certwatch.yml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    r = sub.add_parser("run", help="full scan: CT logs, live certificates, look-alike domains")
    r.add_argument("-c", "--config", help="config file (see: certwatch init)")
    r.add_argument("-d", "--domain", action="append", help="domain to watch (repeatable)")
    r.add_argument("--issuer", action="append", help="expected CA name fragment (repeatable)")
    r.add_argument("--source", choices=sorted(ct.SOURCES), help="CT source (default crtsh)")
    r.add_argument("--warn-days", type=int, help="expiry warning window in days (default 30)")
    r.add_argument("--keyword", action="append", help="brand word to watch in new certificates")
    r.add_argument("--no-live", action="store_true", help="skip live TLS checks")
    r.add_argument("--no-lookalikes", action="store_true", help="skip look-alike domain checks")
    r.add_argument("--webhook", help="chat webhook URL (or set CERTWATCH_WEBHOOK)")
    r.add_argument("-o", "--out", default="certwatch_out", help="output folder (keep the same one between runs)")
    r.add_argument("--fail-on", choices=["high", "medium", "low"], help="exit 3 on findings at or above this")
    r.set_defaults(func=cmd_run)

    c = sub.add_parser("check", help="check live certificates on specific hosts")
    c.add_argument("hosts", nargs="+", help="host or host:port")
    c.add_argument("--warn-days", type=int, default=30)
    c.add_argument("--timeout", type=float, default=5)
    c.set_defaults(func=cmd_check)

    lk = sub.add_parser("lookalikes", help="list or check look-alike domains")
    lk.add_argument("-d", "--domain", action="append", required=True)
    lk.add_argument("--tld", action="append", help="extra TLD to try (repeatable)")
    lk.add_argument("--resolve", action="store_true", help="check which ones exist in DNS")
    lk.set_defaults(func=cmd_lookalikes)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
