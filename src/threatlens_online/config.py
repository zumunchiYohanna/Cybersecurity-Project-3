"""Configuration isolated from the local assessment application."""

from __future__ import annotations

import math
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SQLITE_PATH = PROJECT_ROOT / "data" / "threatlens_online.sqlite3"


def is_production_mode() -> bool:
    return (
        os.environ.get("THREATLENS_ONLINE_ENV", "").strip().lower() == "production"
        or os.environ.get("FLASK_ENV", "").strip().lower() == "production"
        or bool(os.environ.get("RENDER"))
        or bool(os.environ.get("VERCEL"))
    )


def database_url(*, production: bool | None = None) -> str:
    """Use PostgreSQL only in explicit production mode; otherwise isolate SQLite."""
    production_mode = is_production_mode() if production is None else production
    configured_url = os.environ.get("DATABASE_URL", "").strip()
    if production_mode:
        if not configured_url:
            raise RuntimeError(
                "DATABASE_URL must be configured for ThreatLens Online production."
            )
        return normalize_postgresql_url(configured_url)

    sqlite_path = Path(
        os.environ.get("THREATLENS_ONLINE_SQLITE_PATH", str(DEFAULT_SQLITE_PATH))
    ).expanduser().resolve()
    return URL.create("sqlite", database=str(sqlite_path)).render_as_string(
        hide_password=False
    )


def normalize_postgresql_url(value: str) -> str:
    try:
        url = make_url(value.strip())
    except (ArgumentError, ValueError) as error:
        raise RuntimeError("DATABASE_URL is not a valid PostgreSQL URL.") from error
    if url.drivername not in {
        "postgres",
        "postgresql",
        "postgresql+psycopg",
    } or not url.host or not url.database:
        raise RuntimeError(
            "DATABASE_URL must identify a PostgreSQL database using Psycopg 3."
        )
    query = dict(url.query)
    configured_sslmode = query.get("sslmode")
    if configured_sslmode not in (None, "verify-full"):
        raise RuntimeError(
            "Production DATABASE_URL must use PostgreSQL sslmode=verify-full."
        )
    query["sslmode"] = "verify-full"
    return url.set(drivername="postgresql+psycopg", query=query).render_as_string(
        hide_password=False
    )


def is_strong_secret(value: str) -> bool:
    if len(value) < 43 or len(set(value)) < 20:
        return False
    frequencies = [value.count(character) / len(value) for character in set(value)]
    entropy = -sum(frequency * math.log2(frequency) for frequency in frequencies)
    return entropy >= 4.5


def secret_key(*, production: bool | None = None) -> str:
    production_mode = is_production_mode() if production is None else production
    configured_secret = os.environ.get("THREATLENS_ONLINE_SECRET_KEY", "").strip()
    if configured_secret:
        if production_mode and not is_strong_secret(configured_secret):
            raise RuntimeError(
                "THREATLENS_ONLINE_SECRET_KEY must be a high-entropy secret of at least 43 characters in production."
            )
        return configured_secret
    if production_mode:
        raise RuntimeError(
            "THREATLENS_ONLINE_SECRET_KEY must be configured in production."
        )
    return secrets.token_urlsafe(32)


def public_url(*, production: bool | None = None) -> str:
    production_mode = is_production_mode() if production is None else production
    value = os.environ.get("THREATLENS_ONLINE_PUBLIC_URL", "").strip()
    if not value and not production_mode:
        return "http://127.0.0.1:5001"
    parts = urlsplit(value)
    try:
        parts.port
    except ValueError as error:
        raise RuntimeError(
            "THREATLENS_ONLINE_PUBLIC_URL must include a valid port."
        ) from error
    if (
        not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or (production_mode and parts.scheme != "https")
        or (not production_mode and parts.scheme not in {"http", "https"})
    ):
        raise RuntimeError(
            "THREATLENS_ONLINE_PUBLIC_URL must be a valid public HTTP URL, and HTTPS in production."
        )
    return value.rstrip("/")


def smtp_tls_mode(*, production: bool | None = None) -> str:
    production_mode = is_production_mode() if production is None else production
    default = "starttls" if production_mode else "none"
    mode = os.environ.get("THREATLENS_ONLINE_SMTP_TLS_MODE", default).strip().lower()
    if mode not in {"none", "starttls", "ssl"}:
        raise RuntimeError(
            "THREATLENS_ONLINE_SMTP_TLS_MODE must be none, starttls, or ssl."
        )
    if production_mode and mode == "none":
        raise RuntimeError("SMTP TLS is required in production.")
    return mode
