"""Generate look-alike domains and check which ones exist.

Phishing sites use names that are easy to misread: examp1e.com, exmaple.com,
example-login.com, example.co. This module builds those variations of your
domain and asks DNS which of them are registered.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

VALID_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

KEYBOARD = {
    "q": "wa", "w": "qeas", "e": "wrsd", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj",
    "i": "uojk", "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc",
    "g": "ftyhbv", "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc",
    "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"],
              "e": ["3"], "a": ["4"], "s": ["5"], "g": ["9", "q"], "b": ["6"], "z": ["2"]}
MULTI_GLYPHS = [("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d")]
AFFIXES = ["login", "secure", "account", "support", "help", "sso", "portal", "verify",
           "auth", "mail", "online", "my", "app", "pay", "billing", "hr"]
DEFAULT_TLDS = ["com", "net", "org", "co", "io", "info", "biz", "us", "app", "online", "site"]


def split_domain(domain: str) -> tuple[str, str]:
    """'example.co.uk' -> ('example', 'co.uk'). Pass your registered domain, not a subdomain."""
    label, _, suffix = domain.lower().strip().rstrip(".").partition(".")
    return label, suffix


def _label_variants(label: str) -> dict[str, str]:
    out: dict[str, str] = {}

    def add(v: str, technique: str):
        if v != label and VALID_LABEL.match(v):
            out.setdefault(v, technique)

    for i in range(len(label)):
        add(label[:i] + label[i + 1:], "omission")                      # exmple
        add(label[:i] + label[i] + label[i:], "repetition")             # exxample
        if i < len(label) - 1:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "transposition")  # exmaple
        for k in KEYBOARD.get(label[i], ""):
            add(label[:i] + k + label[i + 1:], "keyboard-typo")         # exanple
        for g in HOMOGLYPHS.get(label[i], []):
            add(label[:i] + g + label[i + 1:], "homoglyph")             # examp1e
        if 0 < i:
            add(label[:i] + "-" + label[i:], "hyphenation")             # exam-ple
    for a, b in MULTI_GLYPHS:
        start = label.find(a)
        while start != -1:
            add(label[:start] + b + label[start + len(a):], "homoglyph")
            start = label.find(a, start + 1)
    for affix in AFFIXES:
        add(f"{label}-{affix}", "keyword")                              # example-login
        add(f"{affix}-{label}", "keyword")                              # login-example
        add(f"{label}{affix}", "keyword")                               # examplelogin
        add(f"{affix}{label}", "keyword")                               # myexample
    return out


def generate(domain: str, tlds: list[str] | None = None) -> dict[str, str]:
    """Look-alike domain -> technique that produced it."""
    label, suffix = split_domain(domain)
    out: dict[str, str] = {}
    for variant, technique in _label_variants(label).items():
        out[f"{variant}.{suffix}"] = technique
    for tld in tlds or DEFAULT_TLDS:
        if tld != suffix:
            out.setdefault(f"{label}.{tld}", "tld-swap")                # example.co
    if "." in suffix:                                                   # example.co.uk -> exampleco.uk
        first, rest = suffix.split(".", 1)
        out.setdefault(f"{label}{first}.{rest}", "dot-omission")
    out.pop(domain.lower(), None)
    return out


def resolve(name: str, lifetime: float = 4.0) -> dict | None:
    """Return {'a': [...], 'mx': [...]} if the domain exists, None if it doesn't or DNS failed."""
    import dns.exception
    import dns.resolver

    res = dns.resolver.Resolver()
    res.lifetime = lifetime
    records: dict[str, list[str]] = {"a": [], "mx": []}
    for rtype, key in (("A", "a"), ("MX", "mx")):
        try:
            answer = res.resolve(name, rtype)
            records[key] = sorted(r.to_text().rstrip(".") for r in answer)
        except dns.resolver.NXDOMAIN:
            return None                         # name doesn't exist: not registered
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue                            # exists, just no record of this type
        except dns.exception.DNSException:
            if rtype == "A":
                return None                     # timeout etc.: treat as unknown, skip
    return records


def find_registered(candidates: dict[str, str], workers: int = 30) -> dict[str, dict]:
    names = list(candidates)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(resolve, names)
    return {n: {**r, "technique": candidates[n]} for n, r in zip(names, results) if r is not None}
