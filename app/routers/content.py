"""Content lifecycle endpoints guarded by require_site_permission."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import commit_with_audit_check, note_audit_write_failure, record_audit, sha256_text
from app.models import ContentItem, ContentVersion, MediaAsset
from app.permissions import Actions, require_site_permission
from app.schemas import ContentCreate, ContentUpdate, ReviewNote, RollbackRequest
from app.deps import get_session

router = APIRouter(prefix="/api/site", tags=["site-content"])

ALLOWED_MEDIA = {
    "image/png": (".png", b"\x89PNG\r\n\x1a\n"),
    "image/jpeg": (".jpg", b"\xff\xd8\xff"),
    "image/webp": (".webp", b"RIFF"),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _item_or_404(session: Session, principal, item_id: uuid.UUID, lock: bool = False) -> ContentItem:
    stmt = select(ContentItem).where(
        ContentItem.id == item_id,
        ContentItem.org_id == principal.org_id,
        ContentItem.site_id == principal.site_id,
        ContentItem.deleted_at.is_(None),
    )
    if lock:
        stmt = stmt.with_for_update()
    item = session.scalars(stmt).one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail={"code": "content_item_not_found"})
    return item


def _version_or_404(session: Session, principal, version_id: uuid.UUID, lock: bool = False) -> ContentVersion:
    stmt = select(ContentVersion).where(
        ContentVersion.id == version_id,
        ContentVersion.org_id == principal.org_id,
        ContentVersion.site_id == principal.site_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    version = session.scalars(stmt).one_or_none()
    if version is None:
        raise HTTPException(status_code=404, detail={"code": "content_version_not_found"})
    return version


def _current_version(session: Session, item: ContentItem, lock: bool = False) -> ContentVersion:
    if item.current_version_id is None:
        raise HTTPException(status_code=409, detail={"code": "content_item_has_no_version"})
    version = session.get(ContentVersion, item.current_version_id, with_for_update=lock)
    if version is None:
        raise HTTPException(status_code=409, detail={"code": "content_item_has_no_version"})
    return version


def _version_payload(version: ContentVersion) -> dict:
    return {
        "version_id": str(version.id),
        "item_id": str(version.item_id),
        "version_no": version.version_no,
        "status": version.status,
        "submitted_by": version.submitted_by,
        "body_sha256": sha256_text(version.body),
    }


def self_review_allowed(*, allow_self_review: bool, submitted_by: str | None, actor_id: str) -> bool:
    """A different actor may always review; the author only when the operator allows it."""
    return submitted_by != actor_id or allow_self_review


def _enforce_self_review(settings, version: ContentVersion, actor_id: str, *, request, session, principal, action: str) -> bool:
    if self_review_allowed(
        allow_self_review=settings.allow_self_review,
        submitted_by=version.submitted_by,
        actor_id=actor_id,
    ):
        return version.submitted_by == actor_id
    audit_failed = False
    try:
        record_audit(
            session,
            request,
            principal,
            action=action,
            target_type="content_version",
            target_id=str(version.id),
            result="denied",
            reason_code="forbidden",
            self_review=True,
        )
    except Exception as exc:
        session.rollback()
        note_audit_write_failure(request, exc)
        audit_failed = True
    raise HTTPException(
        status_code=403,
        detail={
            "code": "self_review_forbidden",
            "version_id": str(version.id),
            "hint": "a different reviewer must review this version, or the operator may enable SITE_ALLOW_SELF_REVIEW",
        },
        headers={"X-Audit-Trail": "write-failed"} if audit_failed else None,
    )


@router.post("/content-items", status_code=201)
def create_content_item(
    payload: ContentCreate,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_DRAFT_CREATE)),
    session: Session = Depends(get_session),
):
    duplicate = session.scalar(
        select(ContentItem.id).where(ContentItem.site_id == principal.site_id, ContentItem.slug == payload.slug)
    )
    if duplicate is not None:
        raise HTTPException(status_code=409, detail={"code": "slug_taken"})
    item = ContentItem(
        org_id=principal.org_id,
        site_id=principal.site_id,
        slug=payload.slug,
        title=payload.title,
        status="draft",
        created_by=principal.user_id,
        updated_by=principal.user_id,
    )
    session.add(item)
    session.flush()
    version = ContentVersion(
        org_id=principal.org_id,
        site_id=principal.site_id,
        item_id=item.id,
        version_no=1,
        body=payload.body,
        status="draft",
        created_by=principal.user_id,
        updated_by=principal.user_id,
    )
    session.add(version)
    session.flush()
    item.current_version_id = version.id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_DRAFT_CREATE,
        target_type="content_item",
        target_id=str(item.id),
        before=None,
        after={"slug": item.slug, "title": item.title, "version_no": 1, "body_sha256": sha256_text(payload.body)},
    )
    commit_with_audit_check(session, request)
    return {
        "id": str(item.id),
        "slug": item.slug,
        "title": item.title,
        "status": item.status,
        "current_version_id": str(version.id),
        "version_id": str(version.id),
        "version_no": 1,
    }


@router.patch("/content-items/{item_id}")
def update_content_item(
    item_id: uuid.UUID,
    payload: ContentUpdate,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_DRAFT_UPDATE)),
    session: Session = Depends(get_session),
):
    if payload.title is None and payload.body is None:
        raise HTTPException(status_code=422, detail={"code": "empty_update"})
    item = _item_or_404(session, principal, item_id, lock=True)
    version = _current_version(session, item, lock=True)
    before = _version_payload(version)
    if version.status in ("draft", "rejected"):
        version.body = payload.body if payload.body is not None else version.body
        version.status = "draft"
        version.updated_by = principal.user_id
        item.status = "draft"
    else:
        base_body = payload.body if payload.body is not None else version.body
        next_no = session.scalar(
            select(ContentVersion.version_no)
            .where(ContentVersion.item_id == item.id)
            .order_by(ContentVersion.version_no.desc())
            .limit(1)
        ) or 0
        version = ContentVersion(
            org_id=principal.org_id,
            site_id=principal.site_id,
            item_id=item.id,
            version_no=next_no + 1,
            body=base_body,
            status="draft",
            created_by=principal.user_id,
            updated_by=principal.user_id,
        )
        session.add(version)
        session.flush()
        item.current_version_id = version.id
        item.status = "draft"
    if payload.title is not None:
        item.title = payload.title
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_DRAFT_UPDATE,
        target_type="content_item",
        target_id=str(item.id),
        before=before,
        after=_version_payload(version),
    )
    commit_with_audit_check(session, request)
    return {
        "id": str(item.id),
        "slug": item.slug,
        "title": item.title,
        "status": item.status,
        "current_version_id": str(item.current_version_id),
        "version_id": str(version.id),
        "version_no": version.version_no,
    }


@router.post("/content-items/{item_id}/media", status_code=201)
async def upload_media(
    item_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    principal=Depends(require_site_permission(Actions.CONTENT_MEDIA_UPLOAD)),
    session: Session = Depends(get_session),
):
    item = _item_or_404(session, principal, item_id, lock=True)
    if item.status not in ("draft", "rejected", "in_review"):
        raise HTTPException(status_code=409, detail={"code": "media_upload_not_allowed_in_state"})
    content_type = (file.content_type or "").lower()
    if content_type not in ALLOWED_MEDIA:
        raise HTTPException(status_code=415, detail={"code": "unsupported_media_type", "allowed": sorted(ALLOWED_MEDIA)})
    extension, magic = ALLOWED_MEDIA[content_type]
    settings = request.app.state.settings
    limit = int(settings.max_upload_bytes)
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(status_code=413, detail={"code": "media_too_large", "limit_bytes": limit})
    if not data.startswith(magic):
        raise HTTPException(status_code=415, detail={"code": "media_signature_mismatch"})
    storage_key = principal.org_id + "/" + principal.site_id + "/" + uuid.uuid4().hex + extension
    target = Path(settings.media_root) / storage_key
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    asset = MediaAsset(
        org_id=principal.org_id,
        site_id=principal.site_id,
        item_id=item.id,
        storage_key=storage_key,
        original_name=(file.filename or "upload")[:200],
        content_type=content_type,
        size_bytes=len(data),
        checksum_sha256=hashlib.sha256(data).hexdigest(),
        created_by=principal.user_id,
        updated_by=principal.user_id,
    )
    session.add(asset)
    session.flush()
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_MEDIA_UPLOAD,
        target_type="media_asset",
        target_id=str(asset.id),
        before=None,
        after={
            "content_item_id": str(item.id),
            "content_type": content_type,
            "size_bytes": len(data),
            "checksum_sha256": asset.checksum_sha256,
        },
    )
    commit_with_audit_check(session, request)
    return {
        "id": str(asset.id),
        "item_id": str(item.id),
        "storage_key": asset.storage_key,
        "content_type": asset.content_type,
        "size_bytes": asset.size_bytes,
        "checksum_sha256": asset.checksum_sha256,
    }


@router.post("/content-items/{item_id}/submit")
def submit_for_review(
    item_id: uuid.UUID,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_SUBMIT)),
    session: Session = Depends(get_session),
):
    item = _item_or_404(session, principal, item_id, lock=True)
    version = _current_version(session, item, lock=True)
    if version.status not in ("draft", "rejected"):
        raise HTTPException(status_code=409, detail={"code": "invalid_state", "version_status": version.status})
    before = {"version_status": version.status, "item_status": item.status}
    version.status = "in_review"
    version.submitted_by = principal.user_id
    version.submitted_at = _now()
    version.updated_by = principal.user_id
    item.status = "in_review"
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_SUBMIT,
        target_type="content_version",
        target_id=str(version.id),
        before=before,
        after={"version_status": "in_review", "submitted_by": principal.user_id},
    )
    commit_with_audit_check(session, request)
    return {"item_id": str(item.id), "version_id": str(version.id), "status": version.status}


@router.post("/content-versions/{version_id}/approve")
def approve_version(
    version_id: uuid.UUID,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_APPROVE)),
    session: Session = Depends(get_session),
):
    version = _version_or_404(session, principal, version_id, lock=True)
    item = _item_or_404(session, principal, version.item_id, lock=True)
    if version.status != "in_review":
        raise HTTPException(status_code=409, detail={"code": "invalid_state", "version_status": version.status})
    settings = request.app.state.settings
    self_review = _enforce_self_review(
        settings,
        version,
        principal.user_id,
        request=request,
        session=session,
        principal=principal,
        action=Actions.CONTENT_APPROVE,
    )
    before = {"version_status": version.status, "reviewed_by": version.reviewed_by}
    version.status = "approved"
    version.reviewed_by = principal.user_id
    version.reviewed_at = _now()
    version.updated_by = principal.user_id
    version.review_note = None
    item.status = "approved"
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_APPROVE,
        target_type="content_version",
        target_id=str(version.id),
        before=before,
        after={"version_status": "approved", "reviewed_by": principal.user_id, "self_review": self_review},
        self_review=self_review,
    )
    commit_with_audit_check(session, request)
    return {
        "item_id": str(item.id),
        "version_id": str(version.id),
        "status": version.status,
        "self_review": self_review,
    }


@router.post("/content-versions/{version_id}/reject")
def reject_version(
    version_id: uuid.UUID,
    payload: ReviewNote,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_REJECT)),
    session: Session = Depends(get_session),
):
    version = _version_or_404(session, principal, version_id, lock=True)
    item = _item_or_404(session, principal, version.item_id, lock=True)
    if version.status != "in_review":
        raise HTTPException(status_code=409, detail={"code": "invalid_state", "version_status": version.status})
    settings = request.app.state.settings
    self_review = _enforce_self_review(
        settings,
        version,
        principal.user_id,
        request=request,
        session=session,
        principal=principal,
        action=Actions.CONTENT_REJECT,
    )
    before = {"version_status": version.status}
    version.status = "rejected"
    version.reviewed_by = principal.user_id
    version.reviewed_at = _now()
    version.review_note = payload.note
    version.updated_by = principal.user_id
    item.status = "rejected"
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_REJECT,
        target_type="content_version",
        target_id=str(version.id),
        before=before,
        after={"version_status": "rejected", "reviewed_by": principal.user_id, "self_review": self_review},
        self_review=self_review,
    )
    commit_with_audit_check(session, request)
    return {"item_id": str(item.id), "version_id": str(version.id), "status": version.status}


@router.post("/content-versions/{version_id}/publish")
def publish_version(
    version_id: uuid.UUID,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_PUBLISH)),
    session: Session = Depends(get_session),
):
    version = _version_or_404(session, principal, version_id, lock=True)
    item = _item_or_404(session, principal, version.item_id, lock=True)
    if version.status != "approved":
        raise HTTPException(status_code=409, detail={"code": "invalid_state", "version_status": version.status})
    before = {"version_status": version.status, "current_version_id": str(item.current_version_id) if item.current_version_id else None}
    version.status = "published"
    version.published_at = _now()
    version.updated_by = principal.user_id
    item.current_version_id = version.id
    item.status = "published"
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_PUBLISH,
        target_type="content_version",
        target_id=str(version.id),
        before=before,
        after={"version_status": "published", "current_version_id": str(version.id)},
    )
    commit_with_audit_check(session, request)
    return {"item_id": str(item.id), "version_id": str(version.id), "status": item.status}


@router.post("/content-items/{item_id}/rollback")
def rollback_item(
    item_id: uuid.UUID,
    payload: RollbackRequest,
    request: Request,
    principal=Depends(require_site_permission(Actions.CONTENT_ROLLBACK)),
    session: Session = Depends(get_session),
):
    item = _item_or_404(session, principal, item_id, lock=True)
    target = _version_or_404(session, principal, payload.version_id, lock=True)
    if target.item_id != item.id:
        raise HTTPException(status_code=409, detail={"code": "version_belongs_to_another_item"})
    if target.status != "published":
        raise HTTPException(status_code=409, detail={"code": "rollback_target_not_published"})
    if item.current_version_id == target.id:
        raise HTTPException(status_code=409, detail={"code": "already_current_version"})
    before = {"current_version_id": str(item.current_version_id) if item.current_version_id else None}
    item.current_version_id = target.id
    item.status = "published"
    item.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.CONTENT_ROLLBACK,
        target_type="content_item",
        target_id=str(item.id),
        before=before,
        after={"current_version_id": str(target.id), "version_no": target.version_no},
    )
    commit_with_audit_check(session, request)
    return {"item_id": str(item.id), "current_version_id": str(target.id), "status": item.status}
