"""Start ReconX:  python run.py

* APP_ENV=development -> Flask development server (auto reload / debugger if FLASK_DEBUG=1)
* APP_ENV=production  -> Waitress production server (works on Windows, macOS and Linux)
"""
import os

from wsgi import app


def main() -> None:
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))

    if app.config["APP_ENV"] == "development":
        app.run(host=host, port=port, debug=app.config["DEBUG"])
        return

    from waitress import serve

    behind_proxy = app.config["TRUST_PROXY_HOPS"] > 0
    app.logger.info("ReconX (production) listening on http://%s:%s (behind proxy: %s)",
                    host, port, behind_proxy)
    serve(
        app,
        host=host,
        port=port,
        threads=int(os.getenv("WAITRESS_THREADS", "8")),
        max_request_body_size=1_048_576,
        ident="ReconX",
        # Waitress strips X-Forwarded-* headers by default. When a reverse proxy sits in front
        # (TRUST_PROXY_HOPS>0) let them through so ProxyFix can read the real client IP / scheme.
        # Without a proxy they stay stripped, so clients cannot spoof their IP.
        clear_untrusted_proxy_headers=not behind_proxy,
    )


if __name__ == "__main__":
    main()
