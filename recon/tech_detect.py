"""Technology identification from headers, cookies and HTML (passive fingerprinting)."""
import re

# Each signature may contain: html (regexes on body), headers {name: regex}, cookies [regex],
# meta (regex on <meta name=generator>). Use (?P<v>...) to capture a version.
SIGNATURES = [
    # CMS
    {"name": "WordPress", "cat": "CMS", "html": [r"/wp-content/", r"/wp-includes/"], "meta": r"WordPress (?P<v>[\d.]+)"},
    {"name": "Drupal", "cat": "CMS", "html": [r"Drupal\.settings", r"/sites/default/files"], "meta": r"Drupal (?P<v>[\d.]+)", "headers": {"x-generator": r"Drupal"}},
    {"name": "Joomla", "cat": "CMS", "html": [r"/media/jui/", r"/components/com_"], "meta": r"Joomla! (?P<v>[\d.]+)?"},
    {"name": "Shopify", "cat": "E-commerce", "html": [r"cdn\.shopify\.com", r"Shopify\.theme"], "headers": {"x-shopid": r".+"}},
    {"name": "Magento", "cat": "E-commerce", "html": [r"/static/frontend/Magento", r"Mage\.Cookies"], "cookies": [r"^frontend$"]},
    {"name": "WooCommerce", "cat": "E-commerce", "html": [r"woocommerce"]},
    {"name": "Wix", "cat": "CMS", "html": [r"static\.wixstatic\.com", r"wix-"], "headers": {"x-wix-request-id": r".+"}},
    {"name": "Squarespace", "cat": "CMS", "html": [r"static1\.squarespace\.com"], "meta": r"Squarespace"},
    {"name": "Ghost", "cat": "CMS", "meta": r"Ghost (?P<v>[\d.]+)?"},
    {"name": "Webflow", "cat": "CMS", "html": [r"assets\.website-files\.com", r"data-wf-site"]},
    # Frameworks / libraries
    {"name": "React", "cat": "JavaScript framework", "html": [r"data-reactroot", r"react(?:\.min)?\.js", r"__REACT_DEVTOOLS"]},
    {"name": "Next.js", "cat": "JavaScript framework", "html": [r"/_next/static/", r"__NEXT_DATA__"], "headers": {"x-powered-by": r"Next\.js"}},
    {"name": "Vue.js", "cat": "JavaScript framework", "html": [r"vue(?:\.min)?\.js", r"data-v-[0-9a-f]{6,}"]},
    {"name": "Nuxt.js", "cat": "JavaScript framework", "html": [r"/_nuxt/", r"__NUXT__"]},
    {"name": "Angular", "cat": "JavaScript framework", "html": [r"ng-version=\"(?P<v>[\d.]+)\"", r"ng-app"]},
    {"name": "Svelte", "cat": "JavaScript framework", "html": [r"svelte-[a-z0-9]{6,}"]},
    {"name": "jQuery", "cat": "JavaScript library", "html": [r"jquery[-.]?(?P<v>\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js"]},
    {"name": "Bootstrap", "cat": "UI framework", "html": [r"bootstrap(?:[-.](?P<v>\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.(?:css|js)"]},
    {"name": "Tailwind CSS", "cat": "UI framework", "html": [r"tailwind(?:css)?", r"class=\"[^\"]*\b(?:flex|grid) [^\"]*\bgap-\d"]},
    {"name": "Font Awesome", "cat": "Font", "html": [r"font-?awesome"]},
    {"name": "Google Fonts", "cat": "Font", "html": [r"fonts\.googleapis\.com"]},
    # Backend
    {"name": "PHP", "cat": "Programming language", "headers": {"x-powered-by": r"PHP/?(?P<v>[\d.]+)?"}, "cookies": [r"^PHPSESSID$"]},
    {"name": "ASP.NET", "cat": "Web framework", "headers": {"x-powered-by": r"ASP\.NET", "x-aspnet-version": r"(?P<v>[\d.]+)"}, "cookies": [r"^ASP\.NET_SessionId$"]},
    {"name": "Express", "cat": "Web framework", "headers": {"x-powered-by": r"Express"}},
    {"name": "Django", "cat": "Web framework", "cookies": [r"^csrftoken$"], "html": [r"csrfmiddlewaretoken"]},
    {"name": "Ruby on Rails", "cat": "Web framework", "html": [r"csrf-param", r"data-turbo"], "headers": {"x-powered-by": r"Phusion Passenger"}},
    {"name": "Laravel", "cat": "Web framework", "cookies": [r"^laravel_session$", r"^XSRF-TOKEN$"]},
    {"name": "Java (JSP/Servlet)", "cat": "Programming language", "cookies": [r"^JSESSIONID$"]},
    # Servers / proxies
    {"name": "nginx", "cat": "Web server", "headers": {"server": r"nginx/?(?P<v>[\d.]+)?"}},
    {"name": "Apache HTTP Server", "cat": "Web server", "headers": {"server": r"Apache/?(?P<v>[\d.]+)?"}},
    {"name": "Microsoft IIS", "cat": "Web server", "headers": {"server": r"Microsoft-IIS/?(?P<v>[\d.]+)?"}},
    {"name": "LiteSpeed", "cat": "Web server", "headers": {"server": r"LiteSpeed"}},
    {"name": "Caddy", "cat": "Web server", "headers": {"server": r"Caddy"}},
    {"name": "OpenResty", "cat": "Web server", "headers": {"server": r"openresty"}},
    # CDN / hosting / security
    {"name": "Cloudflare", "cat": "CDN / WAF", "headers": {"server": r"cloudflare", "cf-ray": r".+"}},
    {"name": "Amazon CloudFront", "cat": "CDN / WAF", "headers": {"via": r"CloudFront", "x-amz-cf-id": r".+"}},
    {"name": "Akamai", "cat": "CDN / WAF", "headers": {"server": r"AkamaiGHost", "x-akamai-transformed": r".+"}},
    {"name": "Fastly", "cat": "CDN / WAF", "headers": {"x-served-by": r"cache-", "via": r"varnish"}},
    {"name": "Sucuri", "cat": "CDN / WAF", "headers": {"x-sucuri-id": r".+", "server": r"Sucuri"}},
    {"name": "Vercel", "cat": "Hosting", "headers": {"server": r"Vercel", "x-vercel-id": r".+"}},
    {"name": "Netlify", "cat": "Hosting", "headers": {"server": r"Netlify", "x-nf-request-id": r".+"}},
    {"name": "GitHub Pages", "cat": "Hosting", "headers": {"server": r"GitHub\.com"}},
    {"name": "Amazon S3", "cat": "Hosting", "headers": {"server": r"AmazonS3"}},
    {"name": "Varnish", "cat": "Cache", "headers": {"x-varnish": r".+", "via": r"varnish"}},
    # Analytics / marketing
    {"name": "Google Analytics", "cat": "Analytics", "html": [r"google-analytics\.com/(?:ga|analytics)\.js", r"googletagmanager\.com/gtag/js", r"gtag\("]},
    {"name": "Google Tag Manager", "cat": "Tag manager", "html": [r"googletagmanager\.com/gtm\.js"]},
    {"name": "Facebook Pixel", "cat": "Analytics", "html": [r"connect\.facebook\.net/.+/fbevents\.js", r"fbq\("]},
    {"name": "Hotjar", "cat": "Analytics", "html": [r"static\.hotjar\.com"]},
    {"name": "reCAPTCHA", "cat": "Security", "html": [r"google\.com/recaptcha"]},
    {"name": "HubSpot", "cat": "Marketing", "html": [r"js\.hs-scripts\.com", r"hs-analytics"]},
]


def detect(headers: dict, body: str, cookie_names: list[str]) -> list[dict]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    body = body or ""
    meta_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    generator = meta_match.group(1) if meta_match else ""

    found = []
    for sig in SIGNATURES:
        evidence, version = [], None

        def note(kind, m):
            nonlocal version
            evidence.append(kind)
            if m and "v" in m.groupdict() and m.group("v") and not version:
                version = m.group("v")

        for name, rx in sig.get("headers", {}).items():
            val = lower_headers.get(name)
            if val and (m := re.search(rx, val, re.I)):
                note(f"header: {name}", m)
        for rx in sig.get("html", []):
            if m := re.search(rx, body, re.I):
                note("html", m)
                break
        for rx in sig.get("cookies", []):
            for c in cookie_names:
                if m := re.search(rx, c):
                    note(f"cookie: {c}", m)
        if sig.get("meta") and generator and (m := re.search(sig["meta"], generator, re.I)):
            note("meta generator", m)

        if evidence:
            found.append({
                "name": sig["name"],
                "category": sig["cat"],
                "version": version,
                "evidence": sorted(set(evidence)),
                "confidence": "high" if len(evidence) > 1 or "meta generator" in evidence else "medium",
            })

    return sorted(found, key=lambda t: (t["category"], t["name"]))
