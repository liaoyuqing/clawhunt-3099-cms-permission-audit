"""Audit recording helpers: canonical payload hashes and salted IP digests."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging

from fastapi import Request
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.iam import Principal
from app.models import SiteAuditLog


logger = logging.getLogger(__name__)

# Best-effort audit writes must never rewrite an authorization response. This
# counter is exported for log scraping and is asserted by the 403 tests.
AUDIT_WRITE_FAILURES = {"total": 0}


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


def note_audit_write_failure(request: Request, exc: BaseException) -> None:
    """Degrade traceability only: the 403 decision stands, the audit row may not."""
    AUDIT_WRITE_FAILURES["total"] += 1
    state = request.scope.setdefault("state", {})
    if isinstance(state, dict):
        state["audit_write_failed"] = True
    else:
        setattr(state, "audit_write_failed", True)
    logger.warning("audit write failed: %s: %s", type(exc).__name__, exc)


def commit_with_audit_check(session: Session, request: Request) -> None:
    """Check the invariant before commit; a violation rolls back via get_session."""
    require_audit_invariant(request)
    session.commit()


# Audit payloads are projections, not copies of the business row. Only these
# non-sensitive scalar fields may enter a before/after digest; free text bodies
# are represented by their sha256 plus their character length, so the audit
# trail never stores or hashes article bodies, contact details or other PII.
AUDIT_PAYLOAD_FIELDS = frozenset(
    {
        "slug",
        "title",
        "version_no",
        "version_status",
        "status",
        "attempts",
        "deleted",
        "submitted_by",
        "reviewed_by",
        "self_review",
        "current_version_id",
        "name",
        "capacity",
        "active",
        "start_at",
        "end_at",
        "body_sha256",
        "body_len",
        "content_hash",
        "content_len",
    }
)

# A raw body field is never hashed: it is replaced by digest + length.
BODY_FIELDS = ("body", "body_md", "content")


def audit_payload(payload: dict | None) -> dict | None:
    """Project an audit payload onto the non-sensitive whitelist.

    The digest covers this canonical projection only: whitelisted scalar fields
    plus, for free-text bodies, `body_sha256` and `body_len`. Body text,
    e-mail addresses, phone numbers and other personal data never enter the
    projection (unknown keys are dropped, i.e. the projection fails closed).
    """
    if payload is None:
        return None
    projected: dict = {}
    for key, value in payload.items():
        if key in AUDIT_PAYLOAD_FIELDS:
            projected[key] = value
        elif key in BODY_FIELDS and isinstance(value, str):
            projected["body_sha256"] = sha256_text(value)
            projected["body_len"] = len(value)
    return projected


def payload_hash(payload: dict | None) -> str | None:
    """sha256 of the canonical JSON of a whitelisted audit payload."""
    projection = audit_payload(payload)
    if projection is None:
        return None
    canonical = json.dumps(projection, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ip_digest(client_host: str | None, salt: str) -> str:
    """HMAC-SHA256(SITE_IP_HASH_KEY, client_ip) as hex; the raw address is never stored."""
    if not salt:
        raise ValueError("SITE_IP_HASH_KEY must not be empty")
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
    # before_hash/after_hash are digests of the whitelisted projection built by
    # audit_payload(): a free-text body contributes its sha256 plus its length,
    # never the text itself, and contact details are dropped before hashing.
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
