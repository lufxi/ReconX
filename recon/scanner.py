"""Scan orchestrator: runs every recon module and stores the combined report."""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from extensions import db
from models import Scan, utcnow

from . import (dns_analysis, http_analysis, ip_info, ports, security_checks,
               ssl_info, subdomains, tech_detect, validators, whois_lookup)

log = logging.getLogger("reconx.scanner")


def _safe(fn, *args):
    """Run a module; a failure becomes {"error": ...} instead of aborting the scan."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - one module must never kill the whole report
        log.warning("module %s failed: %s", getattr(fn, "__name__", fn), exc)
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}


def perform_scan(domain: str, active_ports: bool, progress, dns_servers=None) -> dict:
    results: dict = {"domain": domain, "started_at": datetime.now(timezone.utc).isoformat()}

    progress(5, "Validating target")
    public_ips = validators.assert_public(domain)  # raises TargetError for bad / private targets

    progress(12, "Analysing DNS records")
    dns_res = _safe(dns_analysis.analyze, domain, dns_servers)
    results["dns"] = dns_res
    ips = []
    if "error" not in dns_res:
        ips = dns_res["ips"]["ipv4"] + dns_res["ips"]["ipv6"]
    ips = ips or public_ips
    primary_ip = next((ip for ip in ips if validators.is_public_ip(ip)), public_ips[0])

    tasks = {
        "ip_info": ("Discovering IP information", ip_info.analyze, (ips, dns_servers)),
        "whois": ("Looking up WHOIS / RDAP", whois_lookup.lookup, (domain,)),
        "subdomains": ("Enumerating subdomains (passive)", subdomains.enumerate_subdomains, (domain, dns_servers)),
        "http": ("Analysing HTTP response", http_analysis.analyze, (domain,)),
        "ssl": ("Inspecting SSL certificate", ssl_info.analyze, (domain, primary_ip)),
    }
    if active_ports:
        tasks["ports"] = ("Checking common ports", ports.scan, (primary_ip,))
    else:
        results["ports"] = {"skipped": True}

    done, total = 0, len(tasks)
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(_safe, fn, *args): (key, label)
                   for key, (label, fn, args) in tasks.items()}
        for fut in as_completed(futures):
            key, label = futures[fut]
            results[key] = fut.result()
            done += 1
            progress(15 + int(70 * done / total), f"Finished: {label}")

    progress(88, "Identifying technologies")
    http = results["http"]
    if "error" not in http:
        body = http.pop("_body", "")
        results["tech"] = _safe(
            tech_detect.detect, http["headers"], body, [c["name"] for c in http["cookies"]]
        )
    else:
        results["tech"] = []

    progress(94, "Evaluating security posture")
    findings, score, grade = security_checks.evaluate(results)
    results["findings"], results["score"], results["grade"] = findings, score, grade
    results["summary"] = _summary(results, primary_ip)
    results["finished_at"] = datetime.now(timezone.utc).isoformat()
    progress(100, "Report ready")
    return results


def _summary(r: dict, primary_ip: str) -> dict:
    def ok(key):
        v = r.get(key)
        return v if isinstance(v, dict) and "error" not in v else {}

    whois, http, ssl_, subs, ports_ = ok("whois"), ok("http"), ok("ssl"), ok("subdomains"), ok("ports")
    dns_ = ok("dns")
    tech = r.get("tech") if isinstance(r.get("tech"), list) else []
    return {
        "domain": r["domain"],
        "tld": r["domain"].rsplit(".", 1)[-1],
        "primary_ip": primary_ip,
        "ipv4": dns_.get("ips", {}).get("ipv4", []),
        "ipv6": dns_.get("ips", {}).get("ipv6", []),
        "registrar": whois.get("registrar"),
        "created": whois.get("created"),
        "expires": whois.get("expires"),
        "age_days": whois.get("age_days"),
        "nameservers": dns_.get("nameservers") or whois.get("nameservers") or [],
        "status_code": http.get("status"),
        "final_url": http.get("final_url"),
        "server": http.get("server"),
        "page_title": http.get("title"),
        "ssl_issuer": ssl_.get("issuer_org") or ssl_.get("issuer_cn"),
        "ssl_days_remaining": ssl_.get("days_remaining"),
        "technologies": [t["name"] for t in tech],
        "subdomain_count": subs.get("count", 0),
        "open_ports": len(ports_.get("open", [])) if ports_ and not ports_.get("skipped") else None,
        "finding_counts": {sev: sum(1 for f in r["findings"] if f["severity"] == sev)
                           for sev in security_checks.PENALTY},
    }


# ---------------------------------------------------------------- runner
def _worker(app, scan_id: int):
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status, scan.progress, scan.stage = "running", 2, "Starting"
        db.session.commit()

        def progress(pct, stage):
            scan.progress, scan.stage = pct, stage[:80]
            db.session.commit()

        try:
            results = perform_scan(scan.domain, scan.active_ports, progress,
                                   app.config.get("DNS_SERVERS") or None)
            scan.results = results
            scan.score, scan.grade = results["score"], results["grade"]
            scan.status, scan.progress = "completed", 100
        except validators.TargetError as exc:
            scan.status, scan.error = "failed", str(exc)
        except Exception:  # noqa: BLE001
            log.exception("scan %s crashed", scan_id)
            scan.status, scan.error = "failed", "An unexpected error occurred while scanning."
        scan.finished_at = utcnow()
        db.session.commit()
        db.session.remove()


def start_scan(app, scan_id: int):
    if app.config.get("SCAN_ASYNC", True):
        threading.Thread(target=_worker, args=(app, scan_id), daemon=True).start()
    else:
        _worker(app, scan_id)
