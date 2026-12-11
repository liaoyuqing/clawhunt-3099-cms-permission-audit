"""Audit recording helpers: canonical payload hashes and salted IP digests."""

from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import Request
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.iam import Principal
from app.models import SiteAuditLog


def audit_count_ok(count: int) -> bool:
    """The commit guard accepts exactly one audit row per write request."""
    return count == 1


def audit_writes(request: Request) -> int:
    state = request.scope.get("state") or {}
    if isinstance(state, dict):
        return int(state.get("audit_writes", 0))
    return int(getattr(state, "audit_writes", 0))


def require_audit_invariant(request: Request, count: int | None = None) -> None:
    actual = audit_writes(request) if count is None else count
    if not audit_count_ok(actual):
        raise HTTPException(
            status_code=500,
            detail={"code": "audit_invariant_violation", "audit_writes": actual},
        )


def commit_with_audit_check(session: Session, request: Request) -> None:
    """Check the invariant before commit; a violation rolls back via get_session."""
    require_audit_invariant(request)
    session.commit()


def payload_hash(payload: dict | None) -> str | None:
    if payload is None:
        return None
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ip_digest(client_host: str | None, salt: str) -> str:
    """HMAC-SHA256(AUDIT_IP_SALT, client_ip) as hex; the raw address is never stored."""
    if not salt:
        raise ValueError("AUDIT_IP_SALT must not be empty")
    return hmac.new(salt.encode("utf-8"), (client_host or "unknown").encode("utf-8"), hashlib.sha256).hexdigest()


def record_audit(
    session: Session,
    request: Request,
    principal: Principal,
    *,
    action: str,
    target_type: str,
    target_id: str,
    before: dict | None = None,
    after: dict | None = None,
    self_review: bool = False,
    result: str = "ok",
    reason_code: str | None = None,
) -> SiteAuditLog:
    settings = request.app.state.settings
    client_host = request.client.host if request.client else None
    row = SiteAuditLog(
        org_id=principal.org_id,
        site_id=principal.site_id,
        actor_id=principal.user_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        before_hash=payload_hash(before),
        after_hash=payload_hash(after),
        ip_hash=ip_digest(client_host, settings.audit_ip_salt),
        result=result,
        reason_code=reason_code,
        self_review=self_review,
    )
    session.add(row)
    session.flush()
    state = request.scope.setdefault("state", {})
    if isinstance(state, dict):
        state["audit_writes"] = int(state.get("audit_writes", 0)) + 1
    else:
        setattr(state, "audit_writes", int(getattr(state, "audit_writes", 0)) + 1)
    return row
