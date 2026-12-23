"""Custom security-posture checks built on top of the collected recon data.

Produces a list of findings (severity, title, detail, recommendation) and a
0-100 posture score with an A-F grade. All checks are passive analysis of data
that was already gathered.
"""
import re

PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


def _f(sev, category, title, detail, fix):
    return {"severity": sev, "category": category, "title": title, "detail": detail, "recommendation": fix}


def _ok(section):
    return section if isinstance(section, dict) and "error" not in section else None


def evaluate(results: dict) -> tuple[list, int, str]:
    findings: list[dict] = []

    http, ssl_, dns_, whois, ports, subs = (
        _ok(results.get("http")), _ok(results.get("ssl")), _ok(results.get("dns")),
        _ok(results.get("whois")), _ok(results.get("ports")), _ok(results.get("subdomains")),
    )

    # ---------------------------------------------------------------- HTTP
    if http:
        if not http["https_available"] or http["final_scheme"] != "https":
            findings.append(_f("high", "Transport", "Site is not served over HTTPS",
                               "The site could only be reached (or ended up) on plain HTTP.",
                               "Install a TLS certificate and redirect all HTTP traffic to HTTPS."))
        elif http.get("http_to_https") is False:
            findings.append(_f("medium", "Transport", "HTTP does not redirect to HTTPS",
                               "Requests to http:// are not redirected to the secure version.",
                               "Add a permanent (301) redirect from HTTP to HTTPS."))
        if http["https_available"] and not http["tls_verified"]:
            findings.append(_f("high", "Transport", "HTTPS certificate is not trusted",
                               "A normal HTTPS client rejected the site's certificate.",
                               "Use a certificate from a trusted CA that matches the hostname."))

        sh = http["security_headers"]
        https = http["final_scheme"] == "https"
        if https and not sh.get("Strict-Transport-Security"):
            findings.append(_f("medium", "Headers", "Missing HSTS header",
                               "Strict-Transport-Security is not set, so browsers may use HTTP.",
                               "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
        elif sh.get("Strict-Transport-Security"):
            m = re.search(r"max-age=(\d+)", sh["Strict-Transport-Security"], re.I)
            if m and int(m.group(1)) < 15552000:
                findings.append(_f("low", "Headers", "HSTS max-age is short",
                                   f"max-age={m.group(1)} seconds (< 6 months).",
                                   "Raise max-age to at least 31536000 (1 year)."))
        if not sh.get("Content-Security-Policy"):
            findings.append(_f("medium", "Headers", "Missing Content-Security-Policy",
                               "No CSP is set, which weakens protection against XSS.",
                               "Define a restrictive Content-Security-Policy."))
        if not sh.get("X-Frame-Options") and "frame-ancestors" not in (sh.get("Content-Security-Policy") or ""):
            findings.append(_f("low", "Headers", "Clickjacking protection missing",
                               "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                               "Send 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'none''."))
        if (sh.get("X-Content-Type-Options") or "").lower() != "nosniff":
            findings.append(_f("low", "Headers", "Missing X-Content-Type-Options",
                               "Browsers may MIME-sniff responses.",
                               "Send 'X-Content-Type-Options: nosniff'."))
        if not sh.get("Referrer-Policy"):
            findings.append(_f("low", "Headers", "Missing Referrer-Policy",
                               "Full URLs may leak to other sites through the Referer header.",
                               "Send 'Referrer-Policy: strict-origin-when-cross-origin'."))
        if not sh.get("Permissions-Policy"):
            findings.append(_f("info", "Headers", "Missing Permissions-Policy",
                               "Browser features (camera, geolocation...) are not explicitly restricted.",
                               "Add a Permissions-Policy header listing allowed features."))

        if http.get("server") and re.search(r"\d+\.\d+", http["server"]):
            findings.append(_f("low", "Information disclosure", "Server header reveals version",
                               f"Server: {http['server']}",
                               "Hide version details (e.g. 'server_tokens off' in nginx)."))
        if http.get("powered_by"):
            findings.append(_f("low", "Information disclosure", "X-Powered-By header present",
                               f"X-Powered-By: {http['powered_by']}",
                               "Remove the X-Powered-By header."))

        weak = [c["name"] for c in http["cookies"] if https and not c["secure"]]
        if weak:
            findings.append(_f("medium", "Cookies", "Cookies without the Secure flag",
                               "Affected: " + ", ".join(weak[:8]),
                               "Set the Secure attribute on every cookie."))
        weak = [c["name"] for c in http["cookies"] if not c["httponly"]]
        if weak:
            findings.append(_f("low", "Cookies", "Cookies without the HttpOnly flag",
                               "Affected: " + ", ".join(weak[:8]),
                               "Set HttpOnly on cookies that JavaScript does not need."))

        if not (http["well_known"].get("/.well-known/security.txt") or {}).get("found"):
            findings.append(_f("info", "Disclosure policy", "No security.txt published",
                               "Researchers have no standard way to report vulnerabilities.",
                               "Publish /.well-known/security.txt (RFC 9116)."))
    else:
        findings.append(_f("info", "Transport", "HTTP analysis unavailable",
                           "The web server did not respond to HTTP(S) requests.", "Verify the site is online."))

    # ----------------------------------------------------------------- TLS
    if ssl_:
        if ssl_["expired"]:
            findings.append(_f("critical", "Certificate", "TLS certificate has expired",
                               f"Expired on {ssl_['not_after']}.", "Renew the certificate immediately."))
        elif ssl_["days_remaining"] < 15:
            findings.append(_f("high", "Certificate", "TLS certificate expires very soon",
                               f"{ssl_['days_remaining']} days remaining.", "Renew now and automate renewal."))
        elif ssl_["days_remaining"] < 30:
            findings.append(_f("medium", "Certificate", "TLS certificate expires within 30 days",
                               f"{ssl_['days_remaining']} days remaining.", "Renew and automate renewal (e.g. ACME)."))
        if not ssl_["hostname_match"]:
            findings.append(_f("high", "Certificate", "Certificate does not match the hostname",
                               "The domain is not listed in the certificate's subject names.",
                               "Issue a certificate that covers this hostname."))
        if not ssl_["trusted"] and not ssl_["expired"]:
            findings.append(_f("high", "Certificate", "Certificate chain is not trusted",
                               ssl_.get("verify_error") or "Verification failed.",
                               "Serve the full chain from a trusted certificate authority."))
        if ssl_["tls_version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(_f("high", "TLS", "Outdated TLS protocol negotiated",
                               f"Negotiated {ssl_['tls_version']}.", "Allow only TLS 1.2 and TLS 1.3."))
        if ssl_["key_type"] == "RSA" and (ssl_["key_size"] or 0) < 2048:
            findings.append(_f("high", "Certificate", "Weak RSA key",
                               f"RSA {ssl_['key_size']}-bit key.", "Use RSA 2048+ or an ECDSA certificate."))
        if ssl_["signature_hash"] in ("sha1", "md5"):
            findings.append(_f("medium", "Certificate", "Weak certificate signature",
                               f"Signed with {ssl_['signature_hash'].upper()}.", "Reissue with SHA-256 or better."))

    # ----------------------------------------------------------------- DNS
    if dns_:
        em = dns_["email_security"]
        spf, dmarc = em["spf"], em["dmarc"]
        mail_sev = "medium" if em["has_mx"] else "info"
        if not spf["present"]:
            findings.append(_f(mail_sev, "Email security", "No SPF record",
                               "Anyone may be able to spoof email from this domain.",
                               "Publish an SPF TXT record, e.g. 'v=spf1 include:... -all'."))
        elif spf.get("all") == "+":
            findings.append(_f("high", "Email security", "SPF allows any sender (+all)",
                               spf["record"], "Change '+all' to '-all' or '~all'."))
        elif spf.get("all") in ("?", None):
            findings.append(_f("low", "Email security", "SPF policy is permissive",
                               spf["record"], "End the SPF record with '-all' or '~all'."))
        if not dmarc["present"]:
            findings.append(_f(mail_sev, "Email security", "No DMARC record",
                               "Receivers are not told how to handle spoofed mail.",
                               "Publish _dmarc TXT: 'v=DMARC1; p=quarantine; rua=mailto:...'."))
        elif dmarc.get("policy") == "none":
            findings.append(_f("low", "Email security", "DMARC policy is 'none'",
                               dmarc["record"], "Move to p=quarantine, then p=reject."))
        if not dns_["dnssec"]:
            findings.append(_f("info", "DNS", "DNSSEC not enabled",
                               "DNS answers are not cryptographically signed.", "Enable DNSSEC at your registrar/DNS host."))
        if not dns_["caa_present"]:
            findings.append(_f("low", "DNS", "No CAA record",
                               "Any certificate authority may issue certificates for this domain.",
                               "Publish CAA records restricting who may issue certificates."))
        if len(dns_["nameservers"]) == 1:
            findings.append(_f("medium", "DNS", "Only one name server",
                               dns_["nameservers"][0], "Use at least two name servers on separate networks."))

    # --------------------------------------------------------------- WHOIS
    if whois:
        dte = whois.get("days_to_expiry")
        if dte is not None and dte < 0:
            findings.append(_f("high", "Domain", "Domain registration has expired",
                               f"Expired on {whois['expires']}.", "Renew the domain immediately."))
        elif dte is not None and dte < 30:
            findings.append(_f("medium", "Domain", "Domain expires within 30 days",
                               f"{dte} days remaining.", "Renew and enable auto-renew."))
        if whois.get("age_days") is not None and whois["age_days"] < 30:
            findings.append(_f("info", "Domain", "Recently registered domain",
                               f"Registered {whois['age_days']} days ago.", "Informational: new domains deserve extra scrutiny."))

    # --------------------------------------------------------------- Ports
    if ports and not ports.get("skipped"):
        for p in ports["open"]:
            if p["risky"]:
                findings.append(_f("high", "Network", f"{p['service']} exposed on port {p['port']}",
                                   f"Port {p['port']} accepts connections from the internet.",
                                   "Restrict it with a firewall/VPN or bind it to localhost."))

    if subs and subs["count"] > 200:
        findings.append(_f("info", "Attack surface", f"Large number of subdomains ({subs['count']})",
                           "A big attack surface is harder to keep patched.",
                           "Review and decommission unused subdomains."))

    order = {k: i for i, k in enumerate(PENALTY)}
    findings.sort(key=lambda f: order[f["severity"]])
    score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return findings, score, grade
