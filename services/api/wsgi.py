"""Gunicorn WSGI entrypoint for SentinelNet v2 Core API."""

from app import create_api_app

app = create_api_app()
