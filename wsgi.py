"""WSGI entry point for production servers.

    gunicorn -c gunicorn.conf.py wsgi:app          (Linux / macOS / Docker)
    waitress-serve --listen=0.0.0.0:8000 wsgi:app   (Windows)
"""
from app import create_app

app = create_app()
