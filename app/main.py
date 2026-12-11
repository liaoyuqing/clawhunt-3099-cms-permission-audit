"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging

from fastapi import FastAPI
from sqlalchemy import text

from app.audit import replay_audit_fallback
from app.config import ConfigError, Settings, load_settings
from app.db import make_engine, make_session_factory
from app.limits import BodySizeLimitMiddleware
from app.rejections import install_exception_handlers
from app.routers import admin, content


logger = logging.getLogger(__name__)


def _make_lifespan():
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = app.state.settings
        factory = app.state.session_factory

        def _replay_once() -> int:
            session = factory()
            try:
                return replay_audit_fallback(session, settings)
            except Exception as exc:  # the fallback file survives for the next pass
                session.rollback()
                logger.warning("audit fallback replay failed: %s: %s", type(exc).__name__, exc)
                return 0
            finally:
                session.close()

        inserted = await asyncio.to_thread(_replay_once)
        if inserted:
            logger.info("replayed %s audit fallback record(s)", inserted)

        async def _replay_loop() -> None:
            while True:
                await asyncio.sleep(settings.audit_replay_seconds)
                await asyncio.to_thread(_replay_once)

        task = asyncio.create_task(_replay_loop())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    return lifespan


def _verify_runtime_role(settings: Settings, engine) -> None:
    if not settings.app_role and (not settings.allow_owner_login or settings.environment == "production"):
        raise ConfigError(
            "SITE_APP_ROLE is required (or set SITE_ALLOW_OWNER_LOGIN=1 outside production for a development owner connection)"
        )
    table = settings.db_schema + ".site_audit_log"
    with engine.connect() as conn:
        current = conn.execute(text("SELECT current_user")).scalar_one()
        if settings.app_role:
            if current != settings.app_role:
                raise ConfigError("database current_user does not match SITE_APP_ROLE")
            privileges = conn.execute(
                text(
                    "SELECT has_table_privilege(current_user, :table, 'SELECT'),"
                    " has_table_privilege(current_user, :table, 'UPDATE'),"
                    " has_table_privilege(current_user, :table, 'DELETE'),"
                    " has_table_privilege(current_user, :table, 'TRUNCATE')"
                ),
                {"table": table},
            ).one()
            if any(privileges):
                raise ConfigError("SITE_APP_ROLE must not have SELECT/UPDATE/DELETE/TRUNCATE on site_audit_log")


def create_app(
    settings: Settings | None = None,
    engine=None,
    session_factory=None,
) -> FastAPI:
    settings = (settings or load_settings()).validate()
    app = FastAPI(
        lifespan=_make_lifespan(),
        title="Membership site content permissions and audit",
        version="1.0.0",
        description="Role based permission dependency and append-only audit trail for the site back office.",
    )
    app.state.settings = settings
    app.state.engine = engine or make_engine(settings.database_url, schema=settings.db_schema)
    _verify_runtime_role(settings, app.state.engine)
    app.state.session_factory = session_factory or make_session_factory(app.state.engine)
    # Outermost layer: an oversized body is answered with 413 before FastAPI
    # parses, validates or hashes anything, so it cannot exhaust memory first.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    install_exception_handlers(app)
    app.include_router(content.router)
    app.include_router(admin.router)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "environment": settings.environment}

    return app
