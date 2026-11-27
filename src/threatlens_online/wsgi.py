"""WSGI entry point for a separately configured ThreatLens Online service."""

from .app import create_app

app = create_app()
