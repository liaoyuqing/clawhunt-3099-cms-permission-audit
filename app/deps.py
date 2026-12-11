"""Shared request dependencies."""

from __future__ import annotations

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session


def _audit_writes(request: Request) -> int:
    state = request.scope.get("state") or {}
    if isinstance(state, dict):
        return int(state.get("audit_writes", 0))
    return int(getattr(state, "audit_writes", 0))


def _audit_write_failed(request: Request) -> bool:
    state = request.scope.get("state") or {}
    if isinstance(state, dict):
        return bool(state.get("audit_write_failed", False))
    return bool(getattr(state, "audit_write_failed", False))


def get_session(request: Request):
    factory = request.app.state.session_factory
    session: Session = factory()
    try:
        yield session
    except HTTPException as exc:
        if exc.status_code in (403, 404, 409, 422) and _audit_writes(request) > 0:
            if _audit_write_failed(request):
                session.rollback()
            else:
                try:
                    session.commit()
                except Exception as commit_error:
                    session.rollback()
                    raise HTTPException(status_code=500, detail={"code": "audit_write_failed"}) from commit_error
        else:
            session.rollback()
        raise
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
