"""Database schema, application role, engine and client fixtures."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.config import Settings
from app.db import make_engine, make_session_factory
from app.main import create_app
from ops.grant_app_role import apply_grants
from tests.support import ADMIN_DB_URL, TEST_SALT, TEST_SECRET, seed_content as _seed_content

ROOT = Path(__file__).resolve().parents[1]
DB_URL = os.environ.get("SITE_TEST_DB_URL", "")
ADMIN_URL = os.environ.get("SITE_TEST_ADMIN_DB_URL", "")
MISSING_DSN = [name for name, value in (("SITE_TEST_DB_URL", DB_URL), ("SITE_TEST_ADMIN_DB_URL", ADMIN_URL)) if not value]


def _conninfo() -> str:
    return (ADMIN_URL or ADMIN_DB_URL).replace("postgresql+psycopg://", "postgresql://", 1)


def _admin_conn():
    return psycopg.connect(_conninfo(), autocommit=True)


def _migrate(schema: str, database_url: str) -> None:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "alembic"))
    previous_url = os.environ.get("SITE_DB_URL")
    previous_schema = os.environ.get("SITE_DB_SCHEMA")
    os.environ["SITE_DB_URL"] = database_url
    os.environ["SITE_DB_SCHEMA"] = schema
    try:
        command.upgrade(config, "head")
    finally:
        for key, value in (("SITE_DB_URL", previous_url), ("SITE_DB_SCHEMA", previous_schema)):
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _app_url(role: str, login_secret: str) -> str:
    url = make_url(DB_URL)
    return "postgresql+psycopg://" + role + ":" + login_secret + "@" + url.host + ":" + str(url.port) + "/" + url.database


@pytest.fixture(scope="session", autouse=True)
def db_selfcheck():
    """Report database availability once; database tests skip, they never fail."""
    if MISSING_DSN:
        print(
            "missing " + ", ".join(MISSING_DSN) + ": database-backed tests are skipped "
            "and the offline suites still run. Start the bundled cluster with "
            "'docker compose up -d', or run 'ops/bootstrap_db.sh' "
            "('scripts/dev_db.ps1' on Windows) to create both logins and the two DSNs; "
            "docs/testing.md lists every step.",
        )


@pytest.fixture(scope="session")
def admin_engine(db_selfcheck):
    if MISSING_DSN:
        pytest.skip("missing " + ", ".join(MISSING_DSN) + "; see docs/testing.md for the database options")
    engine = create_engine(ADMIN_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_role(admin_engine):
    role = "site_test_app_" + uuid.uuid4().hex[:8]
    login_secret = uuid.uuid4().hex
    with _admin_conn() as conn:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(login_secret))
        )
    try:
        yield role, login_secret
    finally:
        with _admin_conn() as conn:
            conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.fixture(scope="session")
def schema(admin_engine, app_role):
    role, _ = app_role
    name = "cmstest_" + uuid.uuid4().hex[:8]
    with admin_engine.begin() as conn:
        conn.execute(text('CREATE SCHEMA "' + name + '"'))
    _migrate(name, ADMIN_URL)
    with _admin_conn() as conn:
        apply_grants(conn, role, name)
    try:
        yield name
    finally:
        with admin_engine.begin() as conn:
            conn.execute(text('DROP SCHEMA IF EXISTS "' + name + '" CASCADE'))


@pytest.fixture(scope="session")
def app_engine(app_role, schema):
    role, login_secret = app_role
    return make_engine(_app_url(role, login_secret), schema=schema)


@pytest.fixture(scope="session")
def engine(admin_engine, schema):
    """Owner-connected reads/assertions; the application uses app_engine."""
    return make_engine(ADMIN_URL, schema=schema)


@pytest.fixture()
def build_client(app_role, app_engine, schema, tmp_path):
    media_root = tmp_path / "media"
    database_url = _app_url(*app_role)

    def _build(
        *,
        allow_self_review: bool = False,
        max_body_bytes: int | None = None,
        max_upload_bytes: int | None = None,
    ) -> TestClient:
        body_cap = {} if max_body_bytes is None else {"max_body_bytes": max_body_bytes}
        if max_upload_bytes is not None:
            body_cap["max_upload_bytes"] = max_upload_bytes
        settings = Settings(
            database_url=database_url,
            db_schema=schema,
            audit_ip_salt=TEST_SALT,
            iam_stub_secret=TEST_SECRET,
            allow_self_review=allow_self_review,
            iam_stub_enabled=True,
            environment="test",
            media_root=str(media_root),
            audit_fallback_path=str(tmp_path / "audit_fallback.jsonl"),
            app_role=app_role[0],
            **body_cap,
        ).validate()
        app = create_app(
            settings=settings,
            engine=app_engine,
            session_factory=make_session_factory(app_engine),
        )
        return TestClient(app)

    return _build


@pytest.fixture()
def client(build_client):
    return build_client()


@pytest.fixture()
def seed_content(client, engine):
    return _seed_content(client, engine)


@pytest.fixture()
def client_allow_self_review(build_client):
    return build_client(allow_self_review=True)
