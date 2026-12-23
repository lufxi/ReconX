"""Passive subdomain enumeration.

Only third-party public datasets are queried (certificate-transparency logs,
passive DNS). ReconX never brute-forces or sends traffic to the target for this.
"""
from concurrent.futures import ThreadPoolExecutor

import requests

from . import dns_analysis
from .validators import DOMAIN_RE

HEADERS = {"User-Agent": "ReconX/1.0"}
MAX_RESOLVE = 60


def _crtsh(domain):
    r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                     headers=HEADERS, timeout=25)
    r.raise_for_status()
    names = set()
    for row in r.json():
        names.update(row.get("name_value", "").split("\n"))
    return names


def _certspotter(domain):
    r = requests.get("https://api.certspotter.com/v1/issuances",
                     params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                     headers=HEADERS, timeout=20)
    r.raise_for_status()
    names = set()
    for row in r.json():
        names.update(row.get("dns_names", []))
    return names


def _hackertarget(domain):
    r = requests.get("https://api.hackertarget.com/hostsearch/", params={"q": domain},
                     headers=HEADERS, timeout=15)
    r.raise_for_status()
    text = r.text.strip()
    if text.lower().startswith(("error", "api count exceeded")) or "," not in text:
        raise RuntimeError(text[:80] or "empty response")
    return {line.split(",")[0] for line in text.splitlines()}


def _otx(domain):
    r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                     headers=HEADERS, timeout=20)
    r.raise_for_status()
    return {row.get("hostname", "") for row in r.json().get("passive_dns", [])}


SOURCES = {
    "crt.sh": _crtsh,
    "CertSpotter": _certspotter,
    "HackerTarget": _hackertarget,
    "AlienVault OTX": _otx,
}


def _clean(names, domain):
    out = set()
    for n in names:
        n = n.strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if (n == domain or n.endswith("." + domain)) and DOMAIN_RE.match(n):
            out.add(n)
    return out


def enumerate_subdomains(domain: str, servers=None) -> dict:
    found: dict[str, set] = {}
    status = {}

    def run(item):
        name, fn = item
        try:
            names = _clean(fn(domain), domain)
            return name, names, None
        except Exception as exc:
            return name, set(), f"{type(exc).__name__}: {exc}"[:120]

    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        for name, names, err in pool.map(run, SOURCES.items()):
            status[name] = {"ok": err is None, "count": len(names), "error": err}
            for n in names:
                found.setdefault(n, set()).add(name)

    found.pop(domain, None)
    ordered = sorted(found)

    resolver = dns_analysis.make_resolver(servers)

    def resolve(sub):
        a = dns_analysis.query(resolver, sub, "A") or {}
        aaaa = dns_analysis.query(resolver, sub, "AAAA") or {}
        return sub, a.get("values", []) + aaaa.get("values", [])

    ips = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        for sub, addrs in pool.map(resolve, ordered[:MAX_RESOLVE]):
            ips[sub] = addrs

    subs = [
        {"name": n, "sources": sorted(found[n]), "ips": ips.get(n), "resolved": (n in ips)}
        for n in ordered
    ]
    return {
        "count": len(subs),
        "live_count": sum(1 for s in subs if s["ips"]),
        "resolved_limit": MAX_RESOLVE,
        "sources": status,
        "subdomains": subs,
    }
