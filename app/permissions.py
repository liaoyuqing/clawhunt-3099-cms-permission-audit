"""Role matrix and the require_site_permission dependency."""

from __future__ import annotations

import re

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.audit import note_audit_write_failure, record_audit
from app.deps import get_session
from app.iam import Principal, get_principal


class Actions:
    CONTENT_DRAFT_CREATE = "content.draft.create"
    CONTENT_DRAFT_UPDATE = "content.draft.update"
    CONTENT_MEDIA_UPLOAD = "content.media.upload"
    CONTENT_SUBMIT = "content.submit"
    CONTENT_APPROVE = "content.approve"
    CONTENT_REJECT = "content.reject"
    CONTENT_PUBLISH = "content.publish"
    CONTENT_ROLLBACK = "content.rollback"
    ADMIN_VISIT_SLOT_UPDATE = "admin.visit_slot.update"
    ADMIN_LEAD_SYNC_RETRY = "admin.lead_sync.retry"
    ADMIN_APPLICATION_DELETE = "admin.application.delete"
    ADMIN_PRIVACY_POLICY_PUBLISH = "admin.privacy_policy.publish"


ALL_ACTIONS: tuple[str, ...] = (
    Actions.CONTENT_DRAFT_CREATE,
    Actions.CONTENT_DRAFT_UPDATE,
    Actions.CONTENT_MEDIA_UPLOAD,
    Actions.CONTENT_SUBMIT,
    Actions.CONTENT_APPROVE,
    Actions.CONTENT_REJECT,
    Actions.CONTENT_PUBLISH,
    Actions.CONTENT_ROLLBACK,
    Actions.ADMIN_VISIT_SLOT_UPDATE,
    Actions.ADMIN_LEAD_SYNC_RETRY,
    Actions.ADMIN_APPLICATION_DELETE,
    Actions.ADMIN_PRIVACY_POLICY_PUBLISH,
)

PERMISSION_DESCRIPTIONS: dict[str, str] = {
    Actions.CONTENT_DRAFT_CREATE: "create a content draft",
    Actions.CONTENT_DRAFT_UPDATE: "edit a draft or a rejected version",
    Actions.CONTENT_MEDIA_UPLOAD: "upload media for a draft",
    Actions.CONTENT_SUBMIT: "submit a version for review",
    Actions.CONTENT_APPROVE: "approve a version under review",
    Actions.CONTENT_REJECT: "reject a version under review",
    Actions.CONTENT_PUBLISH: "publish an approved version",
    Actions.CONTENT_ROLLBACK: "roll a published item back to an earlier published version",
    Actions.ADMIN_VISIT_SLOT_UPDATE: "configure visit slots",
    Actions.ADMIN_LEAD_SYNC_RETRY: "retry a failed lead sync job",
    Actions.ADMIN_APPLICATION_DELETE: "process (soft delete) a membership application",
    Actions.ADMIN_PRIVACY_POLICY_PUBLISH: "publish a privacy policy version",
}

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "site_editor": frozenset(
        {
            Actions.CONTENT_DRAFT_CREATE,
            Actions.CONTENT_DRAFT_UPDATE,
            Actions.CONTENT_MEDIA_UPLOAD,
            Actions.CONTENT_SUBMIT,
        }
    ),
    "site_reviewer": frozenset(
        {
            Actions.CONTENT_APPROVE,
            Actions.CONTENT_REJECT,
            Actions.CONTENT_PUBLISH,
            Actions.CONTENT_ROLLBACK,
        }
    ),
    "site_admin": frozenset(ALL_ACTIONS),
}

ROLE_NAMES: dict[str, str] = {
    "site_editor": "site editor",
    "site_reviewer": "site reviewer",
    "site_admin": "site administrator",
}

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

DENIAL_TARGET_TYPES: dict[str, str] = {
    Actions.CONTENT_DRAFT_CREATE: "content_item",
    Actions.CONTENT_DRAFT_UPDATE: "content_item",
    Actions.CONTENT_MEDIA_UPLOAD: "media_asset",
    Actions.CONTENT_SUBMIT: "content_version",
    Actions.CONTENT_APPROVE: "content_version",
    Actions.CONTENT_REJECT: "content_version",
    Actions.CONTENT_PUBLISH: "content_version",
    Actions.CONTENT_ROLLBACK: "content_item",
    Actions.ADMIN_VISIT_SLOT_UPDATE: "visit_slot",
    Actions.ADMIN_LEAD_SYNC_RETRY: "lead_sync_job",
    Actions.ADMIN_APPLICATION_DELETE: "membership_application",
    Actions.ADMIN_PRIVACY_POLICY_PUBLISH: "privacy_policy",
}

PATH_PARAM_NAMES = ("item_id", "version_id", "slot_id", "job_id", "application_id")

_PATH_ACTIONS = (
    (re.compile(r"^/api/site/content-items$"), Actions.CONTENT_DRAFT_CREATE),
    (re.compile(r"^/api/site/content-items/[^/]+$"), Actions.CONTENT_DRAFT_UPDATE),
    (re.compile(r"^/api/site/content-items/[^/]+/media$"), Actions.CONTENT_MEDIA_UPLOAD),
    (re.compile(r"^/api/site/content-items/[^/]+/submit$"), Actions.CONTENT_SUBMIT),
    (re.compile(r"^/api/site/content-items/[^/]+/rollback$"), Actions.CONTENT_ROLLBACK),
    (re.compile(r"^/api/site/content-versions/[^/]+/approve$"), Actions.CONTENT_APPROVE),
    (re.compile(r"^/api/site/content-versions/[^/]+/reject$"), Actions.CONTENT_REJECT),
    (re.compile(r"^/api/site/content-versions/[^/]+/publish$"), Actions.CONTENT_PUBLISH),
    (re.compile(r"^/api/site/admin/visit-slots/[^/]+$"), Actions.ADMIN_VISIT_SLOT_UPDATE),
    (re.compile(r"^/api/site/admin/lead-sync/[^/]+/retry$"), Actions.ADMIN_LEAD_SYNC_RETRY),
    (re.compile(r"^/api/site/admin/applications/[^/]+/delete$"), Actions.ADMIN_APPLICATION_DELETE),
    (re.compile(r"^/api/site/admin/privacy-policies$"), Actions.ADMIN_PRIVACY_POLICY_PUBLISH),
)


def action_for_request(request: Request) -> str | None:
    path = request.url.path
    for pattern, action in _PATH_ACTIONS:
        if pattern.match(path):
            return action
    return None


def permissions_for(roles: frozenset[str] | set[str]) -> frozenset[str]:
    granted: set[str] = set()
    for role in roles:
        granted.update(ROLE_PERMISSIONS.get(role, frozenset()))
    return frozenset(granted)


def denial_detail(action: str, roles: frozenset[str] | set[str]) -> dict:
    return {
        "code": "permission_denied",
        "required_action": action,
        "roles": sorted(roles),
    }


def denied_target(request: Request, action: str) -> tuple[str, str]:
    target_type = DENIAL_TARGET_TYPES.get(action, "site_audit_log")
    target_id = ""
    params = request.path_params or {}
    for name in PATH_PARAM_NAMES:
        value = params.get(name)
        if value:
            target_id = str(value)
            break
    return target_type, target_id


def require_site_permission(action: str):
    if action not in ALL_ACTIONS:
        raise ValueError("unknown permission action: " + action)

    async def dependency(
        request: Request,
        principal: Principal = Depends(get_principal),
        session: Session = Depends(get_session),
    ) -> Principal:
        if action not in permissions_for(principal.roles):
            audit_failed = False
            if request.method in WRITE_METHODS:
                target_type, target_id = denied_target(request, action)
                try:
                    record_audit(
                        session,
                        request,
                        principal,
                        action=action,
                        target_type=target_type,
                        target_id=target_id,
                        result="denied",
                        reason_code="forbidden",
                    )
                except Exception as exc:
                    # The authorization verdict (403) is final; a failed audit
                    # sink is a traceability incident, not a server error.
                    session.rollback()
                    note_audit_write_failure(request, exc)
                    audit_failed = True
            raise HTTPException(
                status_code=403,
                detail=denial_detail(action, principal.roles),
                headers={"X-Audit-Trail": "write-failed"} if audit_failed else None,
            )
        return principal

    dependency.__name__ = "require_" + action.replace(".", "_")
    dependency.__permission_action__ = action  # type: ignore[attr-defined]
    return dependency
