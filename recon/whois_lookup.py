"""WHOIS lookup. Uses RDAP (the modern WHOIS) first and falls back to raw port-43 WHOIS."""
import json
import re
import socket
from datetime import datetime, timezone

import requests

UA = {"User-Agent": "ReconX/1.0", "Accept": "application/rdap+json, application/json"}
DATE_FORMATS = ["%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
                "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d"]


def _parse_date(value):
    if not value:
        return None
    value = value.strip()
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        dt = None
        for fmt in DATE_FORMATS:
            try:
                dt = datetime.strptime(value.split(" (")[0], fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _finish(data: dict) -> dict:
    now = datetime.now(timezone.utc)
    created, expires = _parse_date(data.get("created")), _parse_date(data.get("expires"))
    updated = _parse_date(data.get("updated"))
    data["created"] = created.date().isoformat() if created else data.get("created")
    data["expires"] = expires.date().isoformat() if expires else data.get("expires")
    data["updated"] = updated.date().isoformat() if updated else data.get("updated")
    data["age_days"] = (now - created).days if created else None
    data["days_to_expiry"] = (expires - now).days if expires else None
    return data


# ---------------------------------------------------------------- RDAP
def _vcard_field(entity, field):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == field:
            val = item[3]
            return " ".join(val) if isinstance(val, list) else val
    return None


def _rdap(domain: str) -> dict:
    resp = requests.get(f"https://rdap.org/domain/{domain}", headers=UA, timeout=12)
    if resp.status_code != 200:
        raise RuntimeError(f"RDAP returned HTTP {resp.status_code}")
    j = resp.json()

    events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
    registrar = registrar_id = abuse = org = country = None
    for ent in j.get("entities", []):
        roles = ent.get("roles", [])
        if "registrar" in roles:
            registrar = _vcard_field(ent, "fn")
            for pid in ent.get("publicIds", []):
                registrar_id = pid.get("identifier")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    abuse = _vcard_field(sub, "email")
        if "registrant" in roles:
            org = _vcard_field(ent, "org") or _vcard_field(ent, "fn")
            adr = next((i for i in (ent.get("vcardArray") or [None, []])[1] if i and i[0] == "adr"), None)
            if adr and isinstance(adr[3], list) and adr[3]:
                country = adr[3][-1] or None

    return _finish({
        "source": "RDAP",
        "domain": j.get("ldhName", domain).lower(),
        "registrar": registrar,
        "registrar_iana_id": registrar_id,
        "registrar_abuse_email": abuse,
        "registrant_org": org,
        "registrant_country": country,
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "status": j.get("status", []),
        "nameservers": sorted(n.get("ldhName", "").lower() for n in j.get("nameservers", [])),
        "dnssec_signed": (j.get("secureDNS") or {}).get("delegationSigned"),
        "raw": None,
    })


# ------------------------------------------------------------ port 43
def _whois_query(server: str, query: str, timeout=10) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(map(len, chunks)) > 200_000:
                break
    return b"".join(chunks).decode("utf-8", "replace")


def _first(text, *keys):
    for key in keys:
        m = re.search(rf"^\s*{key}\s*:\s*(.+)$", text, re.I | re.M)
        if m:
            return m.group(1).strip()
    return None


def _raw_whois(domain: str) -> dict:
    iana = _whois_query("whois.iana.org", domain)
    server = _first(iana, "refer", "whois")
    if not server:
        raise RuntimeError("No WHOIS server found for this TLD")
    text = _whois_query(server, domain)
    # Thin registries (e.g. .com) point to the registrar's own server.
    referral = _first(text, "Registrar WHOIS Server", "Whois Server")
    if referral and referral.lower() != server.lower():
        try:
            text += "\n\n" + _whois_query(referral.replace("whois://", "").strip("/ "), domain)
        except Exception:
            pass

    ns = sorted({m.group(1).strip().lower().rstrip(".") for m in
                 re.finditer(r"^\s*Name Server\s*:\s*(\S+)", text, re.I | re.M)})
    status = sorted({m.group(1).strip() for m in
                     re.finditer(r"^\s*(?:Domain )?Status\s*:\s*(\S+)", text, re.I | re.M)})
    return _finish({
        "source": f"WHOIS ({server})",
        "domain": domain,
        "registrar": _first(text, "Registrar"),
        "registrar_iana_id": _first(text, "Registrar IANA ID"),
        "registrar_abuse_email": _first(text, "Registrar Abuse Contact Email"),
        "registrant_org": _first(text, "Registrant Organization", "Registrant"),
        "registrant_country": _first(text, "Registrant Country"),
        "created": _first(text, "Creation Date", "Created", "Registered on", "created"),
        "updated": _first(text, "Updated Date", "Last Updated", "Last Modified", "changed"),
        "expires": _first(text, r"Registry Expiry Date", "Registrar Registration Expiration Date",
                          "Expiry Date", "Expires on", "paid-till"),
        "status": status,
        "nameservers": ns,
        "dnssec_signed": None,
        "raw": text[:8000],
    })


def lookup(domain: str) -> dict:
    errors = []
    try:
        return _rdap(domain)
    except Exception as exc:
        errors.append(f"RDAP: {exc}")
    try:
        data = _raw_whois(domain)
        data["note"] = "RDAP unavailable; used port-43 WHOIS."
        return data
    except Exception as exc:
        errors.append(f"WHOIS: {exc}")
    raise RuntimeError("; ".join(errors))
