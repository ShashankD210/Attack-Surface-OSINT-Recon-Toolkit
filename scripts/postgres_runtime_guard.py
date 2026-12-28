"""Fail-closed guard for legacy pipeline entry points.

The current scanner pipeline writes scan history and remediation state through
SQLite-backed adapters. It must not run when the web runtime or platform DB is
configured for PostgreSQL until a verified tenant-bound worker identity exists.
"""
from __future__ import annotations

import os


def require_legacy_pipeline_backend(environ=None, platform_database=None):
    """Return 'sqlite' or reject PostgreSQL configurations before any writes."""
    env = os.environ if environ is None else environ
    backend = str(env.get("AST_WEB_BACKEND", "sqlite")).strip().lower()
    platform_db = str(env.get("AST_PLATFORM_DB") or platform_database or "").strip().lower()
    postgres_dsn = platform_db.startswith(("postgres://", "postgresql://"))
    if backend in {"postgres", "postgresql"} or postgres_dsn:
        raise RuntimeError(
            "the legacy scanner pipeline and scheduler are SQLite-backed; "
            "PostgreSQL mode requires a tenant-bound service identity and "
            "authorized-target grant. Use the PostgreSQL scan service until "
            "the worker cutover is implemented."
        )
    return "sqlite"
