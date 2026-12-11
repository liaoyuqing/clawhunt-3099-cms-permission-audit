"""Alembic environment: URL and optional schema come from the process environment."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine, pool

from app import models  # noqa: F401  (register metadata)
from app.db import Base

config = context.config
target_metadata = Base.metadata


def _database_url() -> str:
    url = os.environ.get("SITE_DB_URL") or config.get_main_option("sqlalchemy.url")
    if not url:
        raise RuntimeError("SITE_DB_URL is not set")
    return url


def _connect_args() -> dict:
    schema = os.environ.get("SITE_DB_SCHEMA")
    if schema:
        return {"options": "-csearch_path=" + schema}
    return {}


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_database_url(), poolclass=pool.NullPool, connect_args=_connect_args())
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
