"""HTTP response analysis with SSRF-safe manual redirect handling."""
import html
import re
import time
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from . import validators

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

MAX_BODY = 400_000
MAX_REDIRECTS = 6
ALLOWED_PORTS = {None, 80, 443, 8080, 8443}
UA = "ReconX/1.0 (+authorized security assessment)"
SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
    "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
]
WELL_KNOWN = ["/robots.txt", "/.well-known/security.txt", "/sitemap.xml"]


def _request(session, url, timeout, verify):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.port not in ALLOWED_PORTS:
        raise validators.TargetError("Redirected to a disallowed scheme or port.")
    validators.assert_public(parsed.hostname)
    t0 = time.perf_counter()
    resp = session.get(url, timeout=timeout, allow_redirects=False, stream=True, verify=verify)
    elapsed = round((time.perf_counter() - t0) * 1000)
    body = resp.raw.read(MAX_BODY, decode_content=True)
    resp.close()
    return resp, body, elapsed


def _parse_cookies(resp):
    cookies = []
    try:
        raw = resp.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        raw = []
    for line in raw:
        parts = [p.strip() for p in line.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = [p.lower() for p in parts[1:]]
        samesite = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), None)
        cookies.append({
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": samesite,
        })
    return cookies


def _chain(start_url, timeout):
    session = requests.Session()
    session.headers["User-Agent"] = UA
    url, chain, verify, tls_verified = start_url, [], True, True
    for _ in range(MAX_REDIRECTS + 1):
        try:
            resp, body, elapsed = _request(session, url, timeout, verify)
        except requests.exceptions.SSLError:
            if not verify:
                raise
            verify, tls_verified = False, False  # still analyse sites with bad certs
            resp, body, elapsed = _request(session, url, timeout, verify)
        chain.append({"url": url, "status": resp.status_code, "time_ms": elapsed,
                      "location": resp.headers.get("Location")})
        loc = resp.headers.get("Location")
        if resp.is_redirect and loc:
            url = urljoin(url, loc)
            continue
        return resp, body, chain, tls_verified
    raise RuntimeError("Too many redirects")


def _title(body: bytes):
    m = re.search(rb"<title[^>]*>(.*?)</title>", body[:100_000], re.I | re.S)
    if not m:
        return None
    return html.unescape(m.group(1).decode("utf-8", "replace")).strip()[:200] or None


def _probe_well_known(base, timeout=6):
    session = requests.Session()
    session.headers["User-Agent"] = UA
    out = {}
    for path in WELL_KNOWN:
        try:
            resp, body, _ = _request(session, base + path, timeout, verify=False)
            ctype = resp.headers.get("Content-Type", "").lower()
            looks_html = b"<html" in body[:300].lower()
            found = resp.status_code == 200 and (not looks_html or path.endswith(".xml") and "xml" in ctype)
            out[path] = {"status": resp.status_code, "found": bool(found)}
        except Exception:
            out[path] = {"status": None, "found": False}
    return out


def analyze(domain: str, timeout: int = 10) -> dict:
    last_error = None
    result = None
    for scheme in ("https", "http"):
        try:
            resp, body, chain, tls_verified = _chain(f"{scheme}://{domain}/", timeout)
            result = (scheme, resp, body, chain, tls_verified)
            break
        except Exception as exc:
            last_error = exc
    if result is None:
        raise RuntimeError(f"Could not fetch the site over HTTPS or HTTP ({last_error})")

    scheme, resp, body, chain, tls_verified = result
    headers = {k: v for k, v in resp.headers.items()}
    lower = {k.lower(): v for k, v in headers.items()}
    final = urlparse(chain[-1]["url"])

    # Does plain HTTP redirect to HTTPS?
    http_to_https = None
    try:
        s = requests.Session()
        s.headers["User-Agent"] = UA
        r2, _, _ = _request(s, f"http://{domain}/", timeout, verify=False)
        http_to_https = r2.is_redirect and (r2.headers.get("Location", "").lower().startswith("https://"))
    except Exception:
        pass

    version = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(getattr(resp.raw, "version", 11), "HTTP/1.1")
    base = f"{final.scheme}://{final.netloc}"
    data = {
        "start_scheme": scheme,
        "final_url": chain[-1]["url"],
        "final_scheme": final.scheme,
        "status": resp.status_code,
        "reason": resp.reason,
        "http_version": version,
        "response_time_ms": chain[0]["time_ms"],
        "redirect_chain": chain,
        "https_available": scheme == "https",
        "tls_verified": tls_verified,
        "http_to_https": http_to_https,
        "server": lower.get("server"),
        "powered_by": lower.get("x-powered-by"),
        "content_type": lower.get("content-type"),
        "content_length": lower.get("content-length") or len(body),
        "title": _title(body),
        "headers": headers,
        "security_headers": {h: lower.get(h.lower()) for h in SECURITY_HEADERS},
        "cookies": _parse_cookies(resp),
        "well_known": _probe_well_known(base),
        "_body": body.decode("utf-8", "replace"),   # consumed by tech detection, then removed
    }
    return data
