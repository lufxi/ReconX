# ReconX – Website Reconnaissance and Information Gathering

[![CI](https://github.com/YOUR-USERNAME/reconx/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR-USERNAME/reconx/actions/workflows/ci.yml)

ReconX is a web-based reconnaissance tool. Enter a domain and it collects domain, DNS, IP, WHOIS, subdomain,
HTTP, technology and SSL information, grades the result, and produces a complete **PDF / JSON reconnaissance report**.

> **Use responsibly.** Only scan domains you own or have explicit permission to assess. Subdomain enumeration uses
> public *passive* sources only. The optional TCP port check is opt-in and requires an authorisation confirmation.
> Private, loopback and internal addresses are always blocked. You are responsible for how you use this tool.

## Features

| Feature | How it works |
|---|---|
| Domain information lookup | Registrar, creation/expiry dates, status, age (RDAP) |
| DNS record analysis | A, AAAA, NS, MX, TXT, SOA, CNAME, CAA + SPF, DMARC, DKIM selectors, DNSSEC (dnspython) |
| IP address discovery | IPv4/IPv6, reverse DNS, ASN, network prefix, country (Team Cymru DNS) |
| Subdomain enumeration | Passive only: crt.sh, CertSpotter, HackerTarget, AlienVault OTX, then DNS-resolved |
| WHOIS lookup | RDAP first, raw port-43 WHOIS fallback |
| HTTP response analysis | SSRF-safe redirect chain, headers, cookies, response time, security headers, robots/security.txt |
| Technology identification | ~50 fingerprints (CMS, frameworks, servers, CDN, analytics) |
| SSL certificate information | Issuer, validity, SANs, key, signature, TLS version, browser trust |
| Port check (optional) | Python `socket` connect check of 22 common ports |
| Security posture score | Custom checks → findings, score 0–100, grade A–F |
| Reports | PDF (ReportLab) and JSON export, Chart.js dashboards |
| Accounts | Flask-Login, Werkzeug password hashing, CSRF protection, per-user history |

**Stack:** Python 3 · Flask · MySQL · SQLAlchemy · Requests · dnspython · socket · ReportLab · Flask-Login ·
Werkzeug · Flask-WTF · Flask-Limiter · cryptography · HTML/CSS/JS · Bootstrap 5 · Chart.js

---

## 1. Local development

```bash
git clone https://github.com/YOUR-USERNAME/reconx.git
cd reconx
python -m venv venv
venv\Scripts\activate            # Windows      (macOS/Linux: source venv/bin/activate)
pip install -r requirements-dev.txt
cp .env.example .env             # Windows: copy .env.example .env
```

Create the MySQL database (edit the password inside `schema.sql` first), then fill in `.env`:

```bash
mysql -u root -p < schema.sql
```

```ini
APP_ENV=development
MYSQL_USER=reconx
MYSQL_PASSWORD=<the password from schema.sql>
```

(No MySQL yet? Use `DATABASE_URL=sqlite:///reconx.db` for a quick try-out.)

```bash
python run.py                    # http://127.0.0.1:5000  (Flask dev server)
pytest -q                        # run the tests (no MySQL/internet needed)
```

---

## 2. Production deployment

Development mode uses Flask's built-in server, which is **not** safe for real traffic. Production mode
(`APP_ENV=production`, the default) switches to a real WSGI server and enforces stricter security:

| | Development | Production |
|---|---|---|
| Server | Flask dev server | Waitress (`python run.py`) or Gunicorn |
| Debugger | optional | always off |
| `SECRET_KEY` | random if missing | **required**, ≥32 chars (app refuses to start otherwise) |
| Cookies | `Secure` off | `Secure`, `HttpOnly`, `SameSite=Lax` |
| HSTS header | no | yes (when served over HTTPS) |
| Errors | debugger / traceback | generic error pages, details only in logs |
| Login protection | – | 5 failed logins/min and 30/hour per IP, 10 registrations/hour |

### Production `.env`

```ini
APP_ENV=production
SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
MYSQL_HOST=127.0.0.1
MYSQL_USER=reconx
MYSQL_PASSWORD=<strong password>
MYSQL_DATABASE=reconx
SESSION_COOKIE_SECURE=1      # you are serving over HTTPS
TRUST_PROXY_HOPS=1           # one reverse proxy (nginx/Caddy) in front
HOST=127.0.0.1               # bind to localhost; the proxy is the public face
PORT=8000
```

### Option A – Waitress (simplest; Windows, macOS, Linux)

```bash
pip install -r requirements.txt
python run.py                # uses Waitress because APP_ENV=production
```

### Option B – Gunicorn (Linux / macOS)

```bash
gunicorn -c gunicorn.conf.py wsgi:app
```

### Option C – Docker Compose (app + MySQL)

Add `MYSQL_ROOT_PASSWORD` and `MYSQL_PASSWORD` to `.env`, then:

```bash
docker compose up -d --build
docker compose logs -f web
```

The app listens on `127.0.0.1:8000`; put a reverse proxy with HTTPS in front of it.

### HTTPS with a reverse proxy

Never expose the Python server directly to the internet. Example nginx server block:

```nginx
server {
    listen 443 ssl http2;
    server_name reconx.example.com;
    # ssl_certificate / ssl_certificate_key (e.g. from Let's Encrypt)

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 90s;
    }
}
```

With Caddy it is just: `reconx.example.com { reverse_proxy 127.0.0.1:8000 }`.

### Health check & operations

* `GET /healthz` → `{"status":"ok"}` (checks the database) – use it for uptime monitors and load balancers.
* Logs go to stdout/stderr (`LOG_LEVEL` controls verbosity).
* Tables are created automatically on first start (`AUTO_CREATE_TABLES=0` to disable).
* Scans run in background threads and their state lives in the database. If the server restarts mid-scan,
  that scan is marked as failed after 10 minutes and can simply be run again.
* Running several servers/workers? Set `RATELIMIT_STORAGE_URI=redis://...` so login limits are shared.

### Security checklist before going live

- [ ] `.env` is **not** in Git (`git ls-files | grep .env` shows only `.env.example`)
- [ ] Strong, unique `SECRET_KEY` and database password; a dedicated MySQL user (not `root`)
- [ ] HTTPS enabled and `SESSION_COOKIE_SECURE=1`
- [ ] MySQL is not exposed to the internet (bind to localhost / private network)
- [ ] Server runs without admin/root rights; firewall allows only 80/443
- [ ] Regular backups of the MySQL database
- [ ] Network-level egress controls if you host it for other people (the tool makes outbound requests)

---

## Project structure

```
reconx/
├── app.py  wsgi.py  run.py       # app factory, WSGI entry, launcher (dev/prod)
├── config.py                     # Development / Production settings (.env)
├── extensions.py  models.py      # db, login, CSRF, rate limiter · User, Scan
├── routes/                       # auth.py, main.py
├── recon/                        # one module per feature
│   ├── validators.py             # domain validation + SSRF guard
│   ├── dns_analysis.py  ip_info.py  whois_lookup.py  subdomains.py
│   ├── http_analysis.py  tech_detect.py  ssl_info.py  ports.py
│   ├── security_checks.py        # findings + score
│   ├── scanner.py                # orchestrator (background thread)
│   └── report_pdf.py             # PDF report
├── templates/  static/           # Bootstrap 5 UI, Chart.js, JS
├── tests/                        # pytest suite
├── Dockerfile  docker-compose.yml  gunicorn.conf.py
├── .github/workflows/ci.yml      # runs tests on every push
└── schema.sql                    # MySQL setup script
```

## Limitations

* Subdomain results depend on free third-party APIs (can be slow or rate limited; failures are shown per source).
* Technology detection is fingerprint based and may miss or misidentify tools.
* The port check covers 22 common ports with a plain TCP connect; it is not a full scanner.
* SSRF protection validates each hostname before connecting; for hostile multi-tenant hosting, also restrict
  the server's network access to internal services.

## License

MIT – see [LICENSE](LICENSE).
