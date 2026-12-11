"""The denied audit row is written in the caller's database transaction."""

from __future__ import annotations

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.audit import record_audit
from app.iam import Principal
from app.models import SiteAuditLog
from tests.support import EDITOR_ID, ORG_ID, SITE_ID


def test_denied_audit_row_shares_request_transaction(client, engine):
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/site/content-items",
            "headers": [],
            "client": ("testclient", 50000),
            "app": client.app,
            "state": {},
        }
    )
    principal = Principal(user_id=EDITOR_ID, org_id=ORG_ID, site_id=SITE_ID, roles=frozenset({"site_editor"}))
    target_id = "txn-boundary"

    with pytest.raises(HTTPException) as caught:
        with engine.begin() as connection:
            session = Session(bind=connection, autoflush=False, expire_on_commit=False)
            try:
                record_audit(
                    session,
                    request,
                    principal,
                    action="content.approve",
                    target_type="content_version",
                    target_id=target_id,
                    result="denied",
                )
                assert session.scalar(
                    select(func.count()).select_from(SiteAuditLog).where(SiteAuditLog.target_id == target_id)
                ) == 1
                raise HTTPException(status_code=403, detail={"code": "permission_denied"})
            finally:
                session.close()

    assert caught.value.status_code == 403
    with engine.connect() as connection:
        remaining = connection.scalar(
            select(func.count()).select_from(SiteAuditLog).where(SiteAuditLog.target_id == target_id)
        )
    assert remaining == 0
