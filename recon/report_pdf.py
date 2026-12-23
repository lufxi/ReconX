"""PDF reconnaissance report (ReportLab)."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

ACCENT = colors.HexColor("#0ea5a4")
DARK = colors.HexColor("#0f172a")
GRID = colors.HexColor("#cbd5e1")
SEV_COLORS = {
    "critical": colors.HexColor("#b91c1c"), "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"), "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#64748b"),
}
GRADE_COLORS = {"A": "#16a34a", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "F": "#b91c1c"}

_ss = getSampleStyleSheet()
BODY = ParagraphStyle("body", parent=_ss["BodyText"], fontSize=8.5, leading=11)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.5, leading=9.5, textColor=colors.HexColor("#475569"))
BOLD = ParagraphStyle("bold", parent=BODY, fontName="Helvetica-Bold")
H1 = ParagraphStyle("h1", parent=_ss["Heading1"], textColor=DARK, fontSize=15, spaceBefore=10, spaceAfter=6)
H2 = ParagraphStyle("h2", parent=_ss["Heading2"], textColor=ACCENT, fontSize=11, spaceBefore=8, spaceAfter=4)
TITLE = ParagraphStyle("title", parent=_ss["Title"], textColor=DARK, fontSize=28, leading=32, alignment=0)


def P(text, style=BODY):
    return Paragraph(escape("—" if text in (None, "") else str(text)), style)


def _table(data, widths, header=True, zebra=True):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), DARK)]
    if zebra:
        for i in range(1 if header else 0, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f1f5f9")))
    t.setStyle(TableStyle(style))
    return t


def _kv(rows):
    data = [[P(k, BOLD), P(v)] for k, v in rows if v is not None]
    return _table(data, [48 * mm, 122 * mm], header=False)


def _hdr(*cols):
    st = ParagraphStyle("th", parent=BOLD, textColor=colors.white)
    return [Paragraph(escape(c), st) for c in cols]


def _err(section, name):
    if isinstance(section, dict) and "error" in section:
        return [P(f"{name} unavailable: {section['error']}", SMALL)]
    return None


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(20 * mm, 10 * mm, "ReconX reconnaissance report — confidential")
    canvas.drawRightString(190 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(scan) -> bytes:
    r = scan.results or {}
    s = r.get("summary", {})
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"ReconX report - {scan.domain}", author="ReconX")
    story = []

    # ------------------------------------------------------------ cover
    story += [Spacer(1, 30 * mm), P("ReconX", ParagraphStyle("brand", parent=H2, fontSize=14)),
              Paragraph("Reconnaissance Report", TITLE), Spacer(1, 6 * mm),
              Paragraph(f"<b>{escape(scan.domain)}</b>", ParagraphStyle("dom", parent=H1, fontSize=20, textColor=ACCENT)),
              Spacer(1, 8 * mm)]
    grade = scan.grade or "-"
    cover = Table(
        [[Paragraph(f'<font size="40" color="{GRADE_COLORS.get(grade, "#64748b")}"><b>{grade}</b></font>',
                    ParagraphStyle("g", alignment=1)),
          [P(f"Security posture score: {scan.score}/100", BOLD),
           P(f"Generated: {scan.created_at:%Y-%m-%d %H:%M} UTC"),
           P(f"Primary IP: {s.get('primary_ip')}"),
           P("Method: passive reconnaissance" + (" + TCP port check" if scan.active_ports else ""))]]],
        colWidths=[40 * mm, 130 * mm])
    cover.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, GRID), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    story += [cover, Spacer(1, 10 * mm),
              P("This report contains information gathered about the domain above. Only use it for domains you "
                "own or are explicitly authorised to assess.", SMALL), PageBreak()]

    # ---------------------------------------------------- executive summary
    fc = s.get("finding_counts", {})
    story.append(Paragraph("1. Executive summary", H1))
    story.append(_kv([
        ("Domain", s.get("domain")), ("IP addresses", ", ".join(s.get("ipv4", []) + s.get("ipv6", []))),
        ("Registrar", s.get("registrar")), ("Registered", s.get("created")),
        ("Expires", s.get("expires")), ("Name servers", ", ".join(s.get("nameservers", []))),
        ("Web server", s.get("server")), ("HTTP status", s.get("status_code")),
        ("Page title", s.get("page_title")), ("TLS issuer", s.get("ssl_issuer")),
        ("TLS days remaining", s.get("ssl_days_remaining")),
        ("Technologies", ", ".join(s.get("technologies", []))),
        ("Subdomains found", s.get("subdomain_count")),
        ("Open ports", s.get("open_ports") if s.get("open_ports") is not None else "not tested"),
        ("Findings", " · ".join(f"{k}: {v}" for k, v in fc.items())),
    ]))

    # ------------------------------------------------------------ findings
    story.append(Paragraph("2. Findings", H1))
    findings = r.get("findings", [])
    if findings:
        rows = [_hdr("Severity", "Finding", "Recommendation")]
        for f in findings:
            sev = f["severity"]
            rows.append([
                Paragraph(f'<font color="{SEV_COLORS[sev].hexval().replace("0x", "#")}"><b>{sev.upper()}</b></font>', BODY),
                [P(f["title"], BOLD), P(f["detail"], SMALL)],
                P(f["recommendation"], SMALL),
            ])
        story.append(_table(rows, [22 * mm, 80 * mm, 68 * mm]))
    else:
        story.append(P("No findings."))

    # ----------------------------------------------------------------- DNS
    story.append(PageBreak())
    story.append(Paragraph("3. DNS analysis", H1))
    dns_ = r.get("dns", {})
    story += _err(dns_, "DNS") or []
    if "records" in dns_:
        rows = [_hdr("Type", "TTL", "Value")]
        for rtype, rec in dns_["records"].items():
            for v in rec["values"]:
                rows.append([P(rtype, BOLD), P(rec["ttl"]), P(v)])
        story.append(_table(rows, [18 * mm, 18 * mm, 134 * mm]))
        em = dns_["email_security"]
        story.append(Paragraph("Email security & DNSSEC", H2))
        story.append(_kv([
            ("SPF", em["spf"].get("record") if em["spf"]["present"] else "Not found"),
            ("DMARC", em["dmarc"].get("record") if em["dmarc"]["present"] else "Not found"),
            ("DKIM selectors found", ", ".join(em["dkim_selectors_found"]) or "None of the common selectors"),
            ("DNSSEC", "Enabled" if dns_["dnssec"] else "Not enabled"),
            ("CAA", "Present" if dns_["caa_present"] else "Not present"),
        ]))

    # ------------------------------------------------------------------ IPs
    story.append(Paragraph("4. IP address discovery", H1))
    ips = r.get("ip_info")
    story += _err(ips, "IP info") or []
    if isinstance(ips, list):
        rows = [_hdr("IP", "Reverse DNS", "ASN / Network", "Country")]
        for i in ips:
            rows.append([P(i["ip"]), P(i.get("ptr")),
                         P(" ".join(x for x in (i.get("asn"), i.get("as_name"), i.get("prefix")) if x)),
                         P(i.get("country"))])
        story.append(_table(rows, [38 * mm, 42 * mm, 74 * mm, 16 * mm]))

    # --------------------------------------------------------------- WHOIS
    story.append(Paragraph("5. WHOIS / domain registration", H1))
    w = r.get("whois", {})
    story += _err(w, "WHOIS") or []
    if w and "error" not in w:
        story.append(_kv([
            ("Source", w.get("source")), ("Registrar", w.get("registrar")),
            ("IANA ID", w.get("registrar_iana_id")), ("Abuse contact", w.get("registrar_abuse_email")),
            ("Registrant org", w.get("registrant_org")), ("Registrant country", w.get("registrant_country")),
            ("Created", w.get("created")), ("Updated", w.get("updated")), ("Expires", w.get("expires")),
            ("Domain age (days)", w.get("age_days")), ("Days to expiry", w.get("days_to_expiry")),
            ("Status", ", ".join(w.get("status", []))), ("Name servers", ", ".join(w.get("nameservers", []))),
        ]))

    # ----------------------------------------------------------- Subdomains
    story.append(PageBreak())
    story.append(Paragraph("6. Subdomains (passive sources)", H1))
    sd = r.get("subdomains", {})
    story += _err(sd, "Subdomain enumeration") or []
    if "subdomains" in sd:
        story.append(P("Sources: " + ", ".join(
            f"{k} ({'ok, ' + str(v['count']) if v['ok'] else 'failed'})" for k, v in sd["sources"].items()), SMALL))
        story.append(P(f"{sd['count']} unique subdomains, {sd['live_count']} resolved "
                       f"(first {sd['resolved_limit']} resolved).", SMALL))
        story.append(Spacer(1, 3 * mm))
        rows = [_hdr("Subdomain", "IP address(es)", "Sources")]
        for sub in sd["subdomains"][:150]:
            rows.append([P(sub["name"]), P(", ".join(sub["ips"] or []) or ("not resolved" if sub["resolved"] else "—")),
                         P(", ".join(sub["sources"]), SMALL)])
        story.append(_table(rows, [70 * mm, 55 * mm, 45 * mm]))
        if sd["count"] > 150:
            story.append(P(f"... and {sd['count'] - 150} more (see the JSON export).", SMALL))

    # ----------------------------------------------------------------- HTTP
    story.append(PageBreak())
    story.append(Paragraph("7. HTTP response analysis", H1))
    h = r.get("http", {})
    story += _err(h, "HTTP analysis") or []
    if h and "error" not in h:
        story.append(_kv([
            ("Final URL", h["final_url"]), ("Status", f"{h['status']} {h.get('reason') or ''}"),
            ("Protocol", h["http_version"]), ("Response time", f"{h['response_time_ms']} ms"),
            ("Server", h.get("server")), ("X-Powered-By", h.get("powered_by")),
            ("Content type", h.get("content_type")), ("Page title", h.get("title")),
            ("HTTP → HTTPS redirect", {True: "Yes", False: "No", None: "Unknown"}[h.get("http_to_https")]),
        ]))
        story.append(Paragraph("Redirect chain", H2))
        story.append(_table([_hdr("Status", "URL")] + [[P(c["status"]), P(c["url"])] for c in h["redirect_chain"]],
                            [18 * mm, 152 * mm]))
        story.append(Paragraph("Security headers", H2))
        story.append(_table([_hdr("Header", "Value")] + [
            [P(k, BOLD), P(v if v else "MISSING")] for k, v in h["security_headers"].items()], [60 * mm, 110 * mm]))
        if h["cookies"]:
            story.append(Paragraph("Cookies", H2))
            story.append(_table([_hdr("Name", "Secure", "HttpOnly", "SameSite")] + [
                [P(c["name"]), P("yes" if c["secure"] else "no"), P("yes" if c["httponly"] else "no"),
                 P(c["samesite"])] for c in h["cookies"]], [70 * mm, 25 * mm, 25 * mm, 50 * mm]))

    # ------------------------------------------------------------------ SSL
    story.append(Paragraph("8. SSL / TLS certificate", H1))
    c = r.get("ssl", {})
    story += _err(c, "SSL analysis") or []
    if c and "error" not in c:
        story.append(_kv([
            ("Subject", c["subject_cn"]), ("Issuer", f"{c.get('issuer_org') or ''} ({c.get('issuer_cn')})"),
            ("Valid from", c["not_before"]), ("Valid until", f"{c['not_after']} ({c['days_remaining']} days left)"),
            ("Trusted by browsers", "Yes" if c["trusted"] else f"No — {c.get('verify_error')}"),
            ("Hostname match", "Yes" if c["hostname_match"] else "No"),
            ("Key", f"{c['key_type']} {c['key_size'] or ''}"), ("Signature hash", c["signature_hash"]),
            ("TLS version", c["tls_version"]), ("Cipher", f"{c['cipher']} ({c['cipher_bits']} bit)"),
            ("SHA-256 fingerprint", c["fingerprint_sha256"]),
            ("Alternative names", ", ".join(c["san"][:40]) + (" ..." if len(c["san"]) > 40 else "")),
        ]))

    # ----------------------------------------------------------------- Tech
    story.append(Paragraph("9. Technology identification", H1))
    tech = r.get("tech") or []
    if isinstance(tech, list) and tech:
        story.append(_table([_hdr("Technology", "Category", "Version", "Confidence")] + [
            [P(t["name"], BOLD), P(t["category"]), P(t.get("version")), P(t["confidence"])] for t in tech],
            [55 * mm, 55 * mm, 30 * mm, 30 * mm]))
    else:
        story.append(P("No technologies identified."))

    # ---------------------------------------------------------------- Ports
    story.append(Paragraph("10. Port check", H1))
    p = r.get("ports", {})
    if p.get("skipped"):
        story.append(P("Not performed (active port check was not requested)."))
    elif "error" in p:
        story += _err(p, "Port check")
    elif p.get("open"):
        story.append(P(f"{p['checked']} common ports checked on {p['ip']}.", SMALL))
        story.append(_table([_hdr("Port", "Service", "Note")] + [
            [P(o["port"]), P(o["service"]), P("Should not be public" if o["risky"] else "")] for o in p["open"]],
            [25 * mm, 60 * mm, 85 * mm]))
    else:
        story.append(P(f"None of the {p.get('checked')} common ports were open."))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
