"""DNS record analysis (dnspython) including email-security and DNSSEC checks."""
import re

import dns.exception
import dns.resolver

RECORD_TYPES = ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CNAME", "CAA"]
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"]


def make_resolver(servers=None) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.timeout = 3
    r.lifetime = 6
    if servers:
        r.nameservers = list(servers)
    return r


def query(resolver, name: str, rtype: str):
    """Return {"ttl": int, "values": [str]} or None."""
    try:
        ans = resolver.resolve(name, rtype, raise_on_no_answer=False)
    except dns.exception.DNSException:
        return None
    if ans.rrset is None:
        return None
    return {"ttl": ans.rrset.ttl, "values": [_fmt(rd, rtype) for rd in ans]}


def _fmt(rd, rtype: str) -> str:
    if rtype == "TXT":
        return b"".join(rd.strings).decode("utf-8", "replace")
    if rtype in ("A", "AAAA"):
        return rd.address
    if rtype == "MX":
        return f"{rd.preference} {rd.exchange.to_text().rstrip('.')}"
    if rtype in ("NS", "CNAME", "PTR"):
        return rd.target.to_text().rstrip(".")
    if rtype == "SOA":
        return (
            f"{rd.mname.to_text().rstrip('.')} {rd.rname.to_text().rstrip('.')} "
            f"serial={rd.serial} refresh={rd.refresh} retry={rd.retry} "
            f"expire={rd.expire} minimum={rd.minimum}"
        )
    return rd.to_text()


def _spf(txts):
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    if not spf:
        return {"present": False}
    m = re.search(r"(?:^|\s)([+\-~?]?)all\b", spf)
    qualifier = (m.group(1) or "+") if m else None
    return {"present": True, "record": spf, "all": qualifier}


def _dmarc(resolver, domain):
    rec = query(resolver, f"_dmarc.{domain}", "TXT")
    txt = next((v for v in (rec or {}).get("values", []) if v.lower().startswith("v=dmarc1")), None)
    if not txt:
        return {"present": False}
    tags = {}
    for part in txt.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return {
        "present": True,
        "record": txt,
        "policy": tags.get("p", "none").lower(),
        "subdomain_policy": tags.get("sp"),
        "rua": tags.get("rua"),
    }


def analyze(domain: str, servers=None) -> dict:
    r = make_resolver(servers)
    records = {}
    for rtype in RECORD_TYPES:
        rec = query(r, domain, rtype)
        if rec:
            records[rtype] = rec

    txts = records.get("TXT", {}).get("values", [])
    dkim = [s for s in DKIM_SELECTORS if query(r, f"{s}._domainkey.{domain}", "TXT")]

    return {
        "records": records,
        "record_counts": {t: len(v["values"]) for t, v in records.items()},
        "ips": {
            "ipv4": records.get("A", {}).get("values", []),
            "ipv6": records.get("AAAA", {}).get("values", []),
        },
        "nameservers": sorted(records.get("NS", {}).get("values", [])),
        "email_security": {
            "spf": _spf(txts),
            "dmarc": _dmarc(r, domain),
            "dkim_selectors_found": dkim,
            "has_mx": "MX" in records,
        },
        "dnssec": query(r, domain, "DNSKEY") is not None,
        "caa_present": "CAA" in records,
    }
