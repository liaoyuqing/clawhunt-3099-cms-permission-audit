"""Layered handling of 404/409/422 responses on write requests.

Two ledgers share site_audit_log. The write ledger (ledger='write') holds exactly
one result=ok row per successful write. The deny ledger (ledger='deny') holds one
action='DENY' row with a reason_code for each 403 (permission dependency),
404 or 409 (this module). A request stopped earlier by request validation (422)
never touches site_audit_log: it appends one row to site_request_reject instead,
so probe traffic cannot pollute either ledger and that table can have its own
retention period. A deny row that cannot be inserted is appended to the local
fallback channel and replayed later; it never changes the 4xx response.
"""

from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.audit import audit_writes, note_audit_write_failure, record_audit
from app.iam import Principal, TokenError, decode_token
from app.permissions import DENIAL_TARGET_TYPES, WRITE_METHODS, action_for_request, denied_target
from app.request_reject import record_request_reject

AUDIT_REJECTION_STATUSES = frozenset({404, 409})

# Closure codes whose meaning is fully carried by the HTTP status.
STATUS_REASON_CODES = {404: "not_found", 409: "conflict", 422: "invalid_request"}

# An explicit invalid-state code wins over the generic status mapping.
INVALID_STATE_CODES = frozenset({"invalid_state", "media_upload_not_allowed_in_state"})


def reason_code_for(status_code: int, detail) -> str:
    """Map an HTTP rejection to the stored reason code."""
    code = detail.get("code") if isinstance(detail, dict) else None
    if code in INVALID_STATE_CODES:
        return "invalid_state"
    return STATUS_REASON_CODES.get(status_code, "not_found")


def _principal(request: Request) -> Principal | None:
    existing = getattr(request.state, "principal", None)
    if existing is not None:
        return existing
    token = request.headers.get("X-IAM-Token")
    if not token:
        return None
    try:
        claims = decode_token(token, request.app.state.settings.iam_stub_secret)
    except TokenError:
        return None
    return Principal(
        user_id=str(claims["sub"]),
        org_id=str(claims["org_id"]),
        site_id=str(claims["site_id"]),
        roles=frozenset(str(role) for role in claims["roles"]),
    )


def _is_tracked_write(request: Request) -> bool:
    return request.method in WRITE_METHODS and request.url.path.startswith("/api/site/")


def _record_business_rejection(request: Request, status_code: int, detail) -> bool:
    """Append the single deny row of a 404/409 call; return True when one was written."""
    if not _is_tracked_write(request) or audit_writes(request) > 0:
        return False
    principal = _principal(request)
    if principal is None:
        return False
    action = action_for_request(request) or "request.rejected"
    if action in DENIAL_TARGET_TYPES:
        target_type, target_id = denied_target(request, action)
    else:
        target_type, target_id = "site_audit_log", ""
    if not target_id:
        target_id = "request"
    session = request.app.state.session_factory()
    try:
        record_audit(
            session,
            request,
            principal,
            action=action,
            target_type=target_type,
            target_id=target_id,
            result="rejected",
            reason_code=reason_code_for(status_code, detail),
        )
        session.commit()
        return True
    except Exception as exc:
        # record_audit already appended the deny record to the fallback file;
        # the 404/409 verdict stands and the response stays a 4xx.
        session.rollback()
        note_audit_write_failure(request, exc)
        return False
    finally:
        session.close()


def _record_request_reject(request: Request, status_code: int) -> None:
    """A request stopped before the business layer lands in site_request_reject."""
    if not _is_tracked_write(request):
        return
    session = request.app.state.session_factory()
    try:
        record_request_reject(session, request, _principal(request), STATUS_REASON_CODES.get(status_code, "invalid_request"))
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def install_exception_handlers(app) -> None:
    @app.exception_handler(HTTPException)
    async def http_exception(request: Request, exc: HTTPException):
        if exc.status_code in AUDIT_REJECTION_STATUSES:
            _record_business_rejection(request, exc.status_code, exc.detail)
        elif exc.status_code == 422:
            _record_request_reject(request, exc.status_code)
        headers = dict(getattr(exc, "headers", None) or {})
        if getattr(request.state, "audit_write_failed", False):
            headers["X-Audit-Trail"] = "write-failed"
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": jsonable_encoder(exc.detail)},
            headers=headers or None,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception(request: Request, exc: RequestValidationError):
        _record_request_reject(request, 422)
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})
