"""IP address discovery: reverse DNS plus ASN / network / country via Team Cymru's DNS service."""
import ipaddress

import dns.reversename

from .dns_analysis import make_resolver, query


def _cymru(resolver, ip: str) -> dict:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        qname = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        nibbles = ".".join(reversed(addr.exploded.replace(":", "")))
        qname = nibbles + ".origin6.asn.cymru.com"

    rec = query(resolver, qname, "TXT")
    if not rec:
        return {}
    parts = [p.strip() for p in rec["values"][0].split("|")]
    if len(parts) < 3:
        return {}
    asn = parts[0].split()[0]
    info = {"asn": f"AS{asn}", "prefix": parts[1], "country": parts[2],
            "registry": parts[3] if len(parts) > 3 else None}

    name = query(resolver, f"AS{asn}.asn.cymru.com", "TXT")
    if name:
        np = [p.strip() for p in name["values"][0].split("|")]
        if len(np) >= 5:
            info["as_name"] = np[4]
    return info


def analyze(ips: list[str], servers=None) -> list[dict]:
    resolver = make_resolver(servers)
    out = []
    for ip in ips[:8]:
        entry = {"ip": ip, "version": ipaddress.ip_address(ip).version, "ptr": None}
        try:
            ptr = query(resolver, dns.reversename.from_address(ip).to_text(), "PTR")
            if ptr:
                entry["ptr"] = ptr["values"][0]
        except Exception:
            pass
        entry.update(_cymru(resolver, ip))
        out.append(entry)
    return out
