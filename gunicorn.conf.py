"""Gunicorn settings:  gunicorn -c gunicorn.conf.py wsgi:app"""
import os

bind = f"{os.getenv('HOST', '0.0.0.0')}:{os.getenv('PORT', '8000')}"
worker_class = "gthread"
workers = int(os.getenv("WEB_CONCURRENCY", "2"))
threads = int(os.getenv("GUNICORN_THREADS", "8"))
timeout = 60
graceful_timeout = 30
keepalive = 5
accesslog = "-"          # access log to stdout
errorlog = "-"           # error log to stderr
loglevel = os.getenv("LOG_LEVEL", "info").lower()
# Note: scans run in background threads inside each worker, so no max_requests recycling.
