import logging
import os
import time

from flask import Flask, jsonify, render_template, request
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from config import get_config
from extensions import csrf, db, limiter, login_manager

CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net; "
    "font-src 'self' https://cdn.jsdelivr.net; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
KEY_HELP = 'python -c "import secrets; print(secrets.token_hex(32))"'


def _validate_production(app: Flask) -> None:
    key = app.config.get("SECRET_KEY") or ""
    if len(key) < 32 or key.lower().startswith(("change-me", "changeme", "secret", "password")):
        raise RuntimeError(
            "Refusing to start in production: SECRET_KEY is missing, too short (<32 chars) "
            f"or still the placeholder. Generate one with:  {KEY_HELP}"
        )
    if not app.config["SESSION_COOKIE_SECURE"]:
        app.logger.warning(
            "SESSION_COOKIE_SECURE is off. Serve ReconX over HTTPS and set SESSION_COOKIE_SECURE=1."
        )
    if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
        app.logger.warning("Production is using SQLite. Use MySQL for real deployments.")


def _setup_logging(app: Flask) -> None:
    level = getattr(logging, str(app.config["LOG_LEVEL"]).upper(), logging.INFO)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    root.setLevel(level)
    app.logger.setLevel(level)


def _create_tables(app: Flask) -> None:
    """create_all with one retry: several workers starting together can race on first run."""
    with app.app_context():
        for attempt in (1, 2):
            try:
                db.create_all()
                return
            except (OperationalError, ProgrammingError) as exc:
                db.session.rollback()
                if attempt == 2:
                    raise
                app.logger.warning("create_all failed (%s); retrying once", exc.__class__.__name__)
                time.sleep(1.5)


def create_app(test_config: dict | None = None) -> Flask:
    test_config = test_config or {}
    env = (test_config.get("APP_ENV") or os.getenv("APP_ENV", "production")).lower()

    app = Flask(__name__)
    app.config.from_object(get_config(env))
    app.config.update(test_config)
    app.config["APP_ENV"] = env

    _setup_logging(app)
    if env == "production":
        _validate_production(app)

    if app.config["TRUST_PROXY_HOPS"] > 0:
        n = app.config["TRUST_PROXY_HOPS"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from routes.auth import bp as auth_bp
    from routes.main import bp as main_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)

    @app.template_filter("dt")
    def fmt_dt(value, fmt="%Y-%m-%d %H:%M"):
        if not value:
            return "—"
        return value.strftime(fmt) + " UTC" if fmt.endswith("%M") else value.strftime(fmt)

    # ------------------------------------------------------------ health
    @app.get("/healthz")
    @limiter.exempt
    def healthz():
        try:
            db.session.execute(text("SELECT 1"))
            return jsonify(status="ok")
        except Exception:  # noqa: BLE001
            app.logger.exception("health check failed")
            return jsonify(status="error"), 503

    # ------------------------------------------------------------ errors
    @app.errorhandler(HTTPException)
    def http_error(err):
        if err.code and err.code >= 500:
            db.session.rollback()
        if request.path.endswith("/status"):
            return jsonify(error=err.name), err.code
        return render_template("error.html", code=err.code, name=err.name,
                               description=err.description), err.code

    @app.errorhandler(Exception)
    def unhandled_error(err):
        db.session.rollback()
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)
        if request.path.endswith("/status"):
            return jsonify(error="Internal Server Error"), 500
        return render_template("error.html", code=500, name="Internal Server Error",
                               description=None), 500

    # ------------------------------------------------- response headers
    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config["SESSION_COOKIE_SECURE"] and request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if resp.mimetype in ("text/html", "application/json"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    if app.config["AUTO_CREATE_TABLES"]:
        _create_tables(app)

    return app
