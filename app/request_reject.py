"""Request-stage rejections go to site_request_reject, never to the audit trail.

A call rejected by request validation (HTTP 422) never reaches the business write
layer, so it is not an audited write. It is recorded in a separate table with its
own retention instead, which keeps probe traffic out of site_audit_log."""

from __future__ import annotations

import uuid

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.iam import Principal


def record_request_reject(session: Session, request: Request, principal: Principal | None, reason_code: str) -> None:
    """Append one row to site_request_reject; the caller commits."""
    endpoint = request.method + " " + request.url.path
    session.execute(
        text(
            "INSERT INTO site_request_reject (id, org_id, site_id, endpoint, reason_code)"
            " VALUES (:id, :org_id, :site_id, :endpoint, :reason_code)"
        ),
        {
            "id": uuid.uuid4(),
            "org_id": principal.org_id if principal else "",
            "site_id": principal.site_id if principal else "",
            "endpoint": endpoint[:200],
            "reason_code": reason_code,
        },
    )
