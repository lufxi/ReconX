"""Run with:  pytest -q   (uses a temporary SQLite database, no MySQL or internet needed)"""
import pytest

from app import create_app
from extensions import db
from models import Scan, User
from recon import scanner, security_checks, tech_detect
from recon.report_pdf import build_pdf
from recon.validators import TargetError, is_public_ip, normalize_domain

SAMPLE = {
    "domain": "example.com",
    "dns": {
        "records": {"A": {"ttl": 300, "values": ["93.184.216.34"]},
                    "MX": {"ttl": 300, "values": ["10 mail.example.com"]},
                    "TXT": {"ttl": 300, "values": ["v=spf1 +all"]}},
        "record_counts": {"A": 1, "MX": 1, "TXT": 1},
        "ips": {"ipv4": ["93.184.216.34"], "ipv6": []},
        "nameservers": ["a.iana-servers.net"],
        "email_security": {"spf": {"present": True, "record": "v=spf1 +all", "all": "+"},
                           "dmarc": {"present": False}, "dkim_selectors_found": [], "has_mx": True},
        "dnssec": False, "caa_present": False,
    },
    "ip_info": [{"ip": "93.184.216.34", "version": 4, "ptr": None, "asn": "AS15133",
                 "prefix": "93.184.216.0/24", "country": "US", "as_name": "EDGECAST"}],
    "whois": {"source": "RDAP", "registrar": "Example Registrar", "created": "1995-08-14",
              "expires": "2030-08-13", "updated": "2024-08-14", "age_days": 11000, "days_to_expiry": 1300,
              "status": ["client delete prohibited"], "nameservers": ["a.iana-servers.net"], "raw": None},
    "subdomains": {"count": 1, "live_count": 1, "resolved_limit": 60,
                   "sources": {"crt.sh": {"ok": True, "count": 1, "error": None}},
                   "subdomains": [{"name": "www.example.com", "sources": ["crt.sh"],
                                   "ips": ["93.184.216.34"], "resolved": True}]},
    "http": {"final_url": "https://example.com/", "final_scheme": "https", "https_available": True,
             "tls_verified": True, "http_to_https": False, "status": 200, "reason": "OK",
             "http_version": "HTTP/1.1", "response_time_ms": 120, "server": "nginx/1.18.0",
             "powered_by": "PHP/7.4", "content_type": "text/html", "title": "Example Domain",
             "redirect_chain": [{"url": "https://example.com/", "status": 200, "time_ms": 120, "location": None}],
             "headers": {"Server": "nginx/1.18.0"},
             "security_headers": {"Strict-Transport-Security": None, "Content-Security-Policy": None,
                                  "X-Frame-Options": None, "X-Content-Type-Options": None,
                                  "Referrer-Policy": None, "Permissions-Policy": None,
                                  "Cross-Origin-Opener-Policy": None, "Cross-Origin-Resource-Policy": None},
             "cookies": [{"name": "sid", "secure": False, "httponly": False, "samesite": None}],
             "well_known": {"/robots.txt": {"status": 404, "found": False},
                            "/.well-known/security.txt": {"status": 404, "found": False},
                            "/sitemap.xml": {"status": 404, "found": False}}},
    "ssl": {"subject_cn": "example.com", "subject_org": None, "issuer_cn": "R3", "issuer_org": "Let's Encrypt",
            "serial": "abc", "not_before": "2024-01-01", "not_after": "2030-01-01", "days_remaining": 10,
            "expired": False, "validity_days": 90, "san": ["example.com"], "hostname_match": True,
            "key_type": "RSA", "key_size": 2048, "signature_hash": "sha256", "fingerprint_sha256": "AA:BB",
            "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256, "trusted": True,
            "verify_error": None, "self_signed": False, "tested_ip": "93.184.216.34"},
    "tech": [{"name": "nginx", "category": "Web server", "version": "1.18.0",
              "evidence": ["header: server"], "confidence": "medium"}],
    "ports": {"skipped": False, "ip": "93.184.216.34", "checked": 22,
              "open": [{"port": 80, "service": "HTTP", "risky": False}, {"port": 3306, "service": "MySQL", "risky": True}]},
}


def _cfg(tmp_path, **extra):
    base = {
        "APP_ENV": "development",
        "TESTING": True,
        "SECRET_KEY": "test-secret-key-" + "x" * 32,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path/'t.db'}",
        "SQLALCHEMY_ENGINE_OPTIONS": {},
        "WTF_CSRF_ENABLED": False,
        "SCAN_ASYNC": False,
        "RATELIMIT_ENABLED": False,
    }
    base.update(extra)
    return base


@pytest.fixture()
def app(tmp_path):
    yield create_app(_cfg(tmp_path))


@pytest.fixture()
def client(app):
    return app.test_client()


def _register_login(client, name="alice"):
    client.post("/register", data={"username": name, "email": f"{name}@x.io",
                                   "password": "supersecret1", "confirm": "supersecret1"})
    return client.post("/login", data={"username": name, "password": "supersecret1"}, follow_redirects=True)


# --------------------------------------------------------------- validators
def test_normalize_domain():
    assert normalize_domain("HTTPS://User@Example.COM:8443/path?x=1") == "example.com"
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    for bad in ["", "localhost", "127.0.0.1", "foo", "a b.com", "-bad.com", "x.internal", "http://"]:
        with pytest.raises(TargetError):
            normalize_domain(bad)


def test_public_ip_detection():
    assert is_public_ip("8.8.8.8")
    for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "fd00::1"]:
        assert not is_public_ip(ip)


# ---------------------------------------------------------- analysis modules
def test_tech_detect():
    found = tech_detect.detect({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"},
                               '<script src="/wp-content/x.js"></script><meta name="generator" content="WordPress 6.4">',
                               ["PHPSESSID"])
    names = {t["name"]: t for t in found}
    assert names["nginx"]["version"] == "1.18.0"
    assert names["PHP"]["version"] == "8.1.2"
    assert names["WordPress"]["version"] == "6.4"


def test_security_checks_scoring():
    findings, score, grade = security_checks.evaluate(SAMPLE)
    titles = {f["title"] for f in findings}
    assert "SPF allows any sender (+all)" in titles
    assert "Missing HSTS header" in titles
    assert "MySQL exposed on port 3306" in titles
    assert "HTTP does not redirect to HTTPS" in titles
    assert 0 <= score < 70 and grade in "DF"
    assert findings[0]["severity"] in ("critical", "high")


# -------------------------------------------------------------------- PDF
def test_pdf_generation():
    scan = Scan(domain="example.com", score=42, grade="F", active_ports=True,
                results={**SAMPLE, "summary": {"domain": "example.com", "finding_counts": {}},
                         "findings": security_checks.evaluate(SAMPLE)[0]})
    from models import utcnow
    scan.created_at = utcnow()
    pdf = build_pdf(scan)
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000


# ------------------------------------------------------------ web / auth
def test_pages_require_login(client):
    for url in ["/dashboard", "/scan", "/history"]:
        assert client.get(url).status_code == 302


def test_register_login_logout(client):
    r = _register_login(client)
    assert b"Dashboard" in r.data
    assert client.get("/").status_code == 200
    assert client.post("/logout", follow_redirects=True).status_code == 200
    assert client.get("/dashboard").status_code == 302


def test_bad_login_and_open_redirect(client):
    _register_login(client)
    client.post("/logout")
    r = client.post("/login", data={"username": "alice", "password": "wrong"})
    assert r.status_code == 401
    r = client.post("/login?next=https://evil.example/", data={"username": "alice", "password": "supersecret1"})
    assert r.headers["Location"].endswith("/dashboard")


def test_scan_flow_with_mocked_modules(client, app, monkeypatch):
    def fake_perform(domain, active_ports, progress, dns_servers=None):
        progress(50, "halfway")
        findings, score, grade = security_checks.evaluate(SAMPLE)
        return {**SAMPLE, "domain": domain, "findings": findings, "score": score, "grade": grade,
                "summary": scanner._summary({**SAMPLE, "findings": findings}, "93.184.216.34")}

    monkeypatch.setattr(scanner, "perform_scan", fake_perform)
    _register_login(client)

    # validation + consent
    assert client.post("/scan", data={"domain": "localhost", "authorized": "on"}).status_code == 400
    assert client.post("/scan", data={"domain": "example.com"}).status_code == 400

    r = client.post("/scan", data={"domain": "https://Example.com/", "authorized": "on", "active_ports": "on"})
    assert r.status_code == 302
    sid = int(r.headers["Location"].rsplit("/", 1)[1])

    page = client.get(f"/scan/{sid}")
    assert page.status_code == 200 and b"example.com" in page.data and b"SPF allows any sender" in page.data
    assert client.get(f"/scan/{sid}/status").get_json()["status"] == "completed"
    pdf = client.get(f"/scan/{sid}/pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    js = client.get(f"/scan/{sid}/json")
    assert js.get_json()["domain"] == "example.com"
    assert client.get("/dashboard").status_code == 200
    assert b"example.com" in client.get("/history").data

    # other users cannot see it
    other = app.test_client()
    _register_login(other, "bob")
    assert other.get(f"/scan/{sid}").status_code == 404
    assert other.get(f"/scan/{sid}/pdf").status_code == 404

    assert client.post(f"/scan/{sid}/delete").status_code == 302
    assert client.get(f"/scan/{sid}").status_code == 404


def test_failed_scan_is_reported(client, monkeypatch):
    def boom(*a, **k):
        raise TargetError("nope.example does not resolve to an IP address.")

    monkeypatch.setattr(scanner, "perform_scan", boom)
    _register_login(client)
    r = client.post("/scan", data={"domain": "nope.example", "authorized": "on"})
    page = client.get(r.headers["Location"])
    assert b"Scan failed" in page.data and b"does not resolve" in page.data


def test_security_headers_on_responses(client):
    r = client.get("/")
    assert "Content-Security-Policy" in r.headers and r.headers["X-Frame-Options"] == "DENY"


# ------------------------------------------------------ production mode
def test_production_requires_strong_secret_key(tmp_path):
    for bad in (None, "", "short", "change-me-to-a-long-random-string-0123456789"):
        with pytest.raises(RuntimeError, match="SECRET_KEY"):
            create_app(_cfg(tmp_path, APP_ENV="production", SECRET_KEY=bad))


def test_unknown_environment_rejected(tmp_path):
    with pytest.raises(RuntimeError, match="APP_ENV"):
        create_app(_cfg(tmp_path, APP_ENV="staging"))


def test_production_defaults_are_secure(tmp_path):
    app = create_app(_cfg(tmp_path, APP_ENV="production", SESSION_COOKIE_SECURE=True))
    assert app.config["DEBUG"] is False
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    c = app.test_client()
    r = c.get("/", base_url="https://reconx.example")
    assert r.status_code == 200
    assert "max-age=31536000" in r.headers["Strict-Transport-Security"]
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_hsts_not_sent_over_plain_http_in_development(client):
    assert "Strict-Transport-Security" not in client.get("/").headers


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.get_json() == {"status": "ok"}


def test_error_pages_do_not_leak_details(app):
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.add_url_rule("/boom", "boom", lambda: 1 / 0)
    c = app.test_client()
    r = c.get("/boom")
    assert r.status_code == 500
    assert b"Internal Server Error" in r.data
    assert b"ZeroDivisionError" not in r.data and b"Traceback" not in r.data
    r = c.get("/does-not-exist")
    assert r.status_code == 404 and b"does not exist" in r.data


def test_login_rate_limit(tmp_path):
    app = create_app(_cfg(tmp_path, RATELIMIT_ENABLED=True, RATELIMIT_STORAGE_URI="memory://"))
    c = app.test_client()
    c.post("/register", data={"username": "carol", "email": "c@x.io",
                              "password": "supersecret1", "confirm": "supersecret1"})
    codes = [c.post("/login", data={"username": "carol", "password": "bad"}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]
    # even the right password is refused while locked out
    assert c.post("/login", data={"username": "carol", "password": "supersecret1"}).status_code == 429


def test_failed_logins_only_count(tmp_path):
    """Successful logins must not use up the brute-force budget."""
    app = create_app(_cfg(tmp_path, RATELIMIT_ENABLED=True))
    c = app.test_client()
    c.post("/register", data={"username": "dave", "email": "d@x.io",
                              "password": "supersecret1", "confirm": "supersecret1"})
    for _ in range(8):
        assert c.post("/login", data={"username": "dave", "password": "supersecret1"}).status_code == 302
        c.post("/logout")
