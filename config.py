import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import URL

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _database_uri() -> str:
    url = os.getenv("DATABASE_URL")
    if url:
        return url
    return URL.create(
        "mysql+pymysql",
        username=os.getenv("MYSQL_USER", "root"),
        password=os.getenv("MYSQL_PASSWORD", ""),
        host=os.getenv("MYSQL_HOST", "127.0.0.1"),
        port=int(os.getenv("MYSQL_PORT", "3306")),
        database=os.getenv("MYSQL_DATABASE", "reconx"),
        query={"charset": "utf8mb4"},
    ).render_as_string(hide_password=False)


class Config:
    """Settings shared by every environment. Defaults are the *secure* (production) ones."""

    APP_ENV = "production"
    DEBUG = False
    TESTING = False

    # Production REQUIRES this (validated in create_app). Never commit it.
    SECRET_KEY = os.getenv("SECRET_KEY")

    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True, "pool_recycle": 280}
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    AUTO_CREATE_TABLES = _bool("AUTO_CREATE_TABLES", "1")

    # Cookies / sessions
    SESSION_COOKIE_NAME = "reconx_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", "1")
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    PREFERRED_URL_SCHEME = "https"
    WTF_CSRF_TIME_LIMIT = 3600 * 8
    MAX_CONTENT_LENGTH = 1_000_000  # forms are tiny; reject anything bigger
    SEND_FILE_MAX_AGE_DEFAULT = 86400  # cache static files for a day

    # Reverse proxy (nginx / Caddy / load balancer): number of proxies in front of the app.
    TRUST_PROXY_HOPS = int(os.getenv("TRUST_PROXY_HOPS", "0"))

    # Logging
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    # Rate limiting (login / register). Use e.g. redis://host:6379 when running several workers.
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # ReconX settings
    SCAN_ASYNC = True  # run scans in a background thread
    SCANS_PER_HOUR = int(os.getenv("SCANS_PER_HOUR", "10"))
    MAX_ACTIVE_SCANS_PER_USER = int(os.getenv("MAX_ACTIVE_SCANS_PER_USER", "2"))
    DNS_SERVERS = [s.strip() for s in os.getenv("DNS_SERVERS", "").split(",") if s.strip()]
    USER_AGENT = "ReconX/1.0 (+authorized security assessment)"


class ProductionConfig(Config):
    pass


class DevelopmentConfig(Config):
    APP_ENV = "development"
    DEBUG = _bool("FLASK_DEBUG", "0")
    # A random key is fine for development (sessions just reset on restart).
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    # Plain http://localhost has no TLS, so secure-only cookies are off by default here.
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", "0")
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PREFERRED_URL_SCHEME = "http"
    SEND_FILE_MAX_AGE_DEFAULT = 0


CONFIGS = {"production": ProductionConfig, "development": DevelopmentConfig}


def get_config(name: str):
    try:
        return CONFIGS[name.strip().lower()]
    except KeyError:
        raise RuntimeError(
            f"Unknown APP_ENV '{name}'. Use 'production' or 'development'."
        ) from None
