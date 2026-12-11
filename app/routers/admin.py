"""Administration endpoints: visit slots, lead sync, applications, privacy policy."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import commit_with_audit_check, record_audit, sha256_text
from app.deps import get_session
from app.models import LeadSyncJob, MembershipApplication, PrivacyPolicy, VisitSlot
from app.permissions import Actions, require_site_permission
from app.schemas import PrivacyPolicyPublish, VisitSlotUpdate

router = APIRouter(prefix="/api/site/admin", tags=["site-admin"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@router.put("/visit-slots/{slot_id}")
def update_visit_slot(
    slot_id: uuid.UUID,
    payload: VisitSlotUpdate,
    request: Request,
    principal=Depends(require_site_permission(Actions.ADMIN_VISIT_SLOT_UPDATE)),
    session: Session = Depends(get_session),
):
    slot = session.scalars(
        select(VisitSlot)
        .where(
            VisitSlot.id == slot_id,
            VisitSlot.org_id == principal.org_id,
            VisitSlot.site_id == principal.site_id,
            VisitSlot.deleted_at.is_(None),
        )
        .with_for_update()
    ).one_or_none()
    if slot is None:
        raise HTTPException(status_code=404, detail={"code": "visit_slot_not_found"})
    start_at = _as_utc(payload.start_at)
    end_at = _as_utc(payload.end_at)
    if end_at <= start_at:
        raise HTTPException(status_code=422, detail={"code": "visit_slot_time_range_invalid"})
    before = {
        "name": slot.name,
        "capacity": slot.capacity,
        "active": slot.active,
        "start_at": slot.start_at.isoformat(),
        "end_at": slot.end_at.isoformat(),
    }
    slot.name = payload.name
    slot.start_at = start_at
    slot.end_at = end_at
    slot.capacity = payload.capacity
    slot.active = payload.active
    slot.updated_by = principal.user_id
    after = {
        "name": slot.name,
        "capacity": slot.capacity,
        "active": slot.active,
        "start_at": slot.start_at.isoformat(),
        "end_at": slot.end_at.isoformat(),
    }
    record_audit(
        session,
        request,
        principal,
        action=Actions.ADMIN_VISIT_SLOT_UPDATE,
        target_type="visit_slot",
        target_id=str(slot.id),
        before=before,
        after=after,
    )
    commit_with_audit_check(session, request)
    return {"id": str(slot.id), "name": slot.name, "capacity": slot.capacity, "active": slot.active}


@router.post("/lead-sync/{job_id}/retry")
def retry_lead_sync(
    job_id: uuid.UUID,
    request: Request,
    principal=Depends(require_site_permission(Actions.ADMIN_LEAD_SYNC_RETRY)),
    session: Session = Depends(get_session),
):
    job = session.scalars(
        select(LeadSyncJob)
        .where(
            LeadSyncJob.id == job_id,
            LeadSyncJob.org_id == principal.org_id,
            LeadSyncJob.site_id == principal.site_id,
            LeadSyncJob.deleted_at.is_(None),
        )
        .with_for_update()
    ).one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail={"code": "lead_sync_job_not_found"})
    if job.status not in ("failed", "retry_pending"):
        raise HTTPException(status_code=409, detail={"code": "invalid_state", "job_status": job.status})
    before = {"status": job.status, "attempts": job.attempts}
    job.status = "retry_pending"
    job.attempts = job.attempts + 1
    job.last_error = None
    job.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.ADMIN_LEAD_SYNC_RETRY,
        target_type="lead_sync_job",
        target_id=str(job.id),
        before=before,
        after={"status": job.status, "attempts": job.attempts},
    )
    commit_with_audit_check(session, request)
    return {"id": str(job.id), "status": job.status, "attempts": job.attempts}


@router.post("/applications/{application_id}/delete")
def delete_application(
    application_id: uuid.UUID,
    request: Request,
    principal=Depends(require_site_permission(Actions.ADMIN_APPLICATION_DELETE)),
    session: Session = Depends(get_session),
):
    application = session.scalars(
        select(MembershipApplication)
        .where(
            MembershipApplication.id == application_id,
            MembershipApplication.org_id == principal.org_id,
            MembershipApplication.site_id == principal.site_id,
        )
        .with_for_update()
    ).one_or_none()
    if application is None:
        raise HTTPException(status_code=404, detail={"code": "application_not_found"})
    if application.deleted_at is not None:
        raise HTTPException(status_code=409, detail={"code": "application_already_deleted"})
    before = {"status": application.status, "deleted": False}
    application.deleted_at = _now()
    application.status = "deleted"
    application.updated_by = principal.user_id
    record_audit(
        session,
        request,
        principal,
        action=Actions.ADMIN_APPLICATION_DELETE,
        target_type="membership_application",
        target_id=str(application.id),
        before=before,
        after={"status": "deleted", "deleted": True},
    )
    commit_with_audit_check(session, request)
    return {"id": str(application.id), "status": application.status, "deleted": True}


@router.post("/privacy-policies", status_code=201)
def publish_privacy_policy(
    payload: PrivacyPolicyPublish,
    request: Request,
    principal=Depends(require_site_permission(Actions.ADMIN_PRIVACY_POLICY_PUBLISH)),
    session: Session = Depends(get_session),
):
    previous = session.scalars(
        select(PrivacyPolicy)
        .where(
            PrivacyPolicy.org_id == principal.org_id,
            PrivacyPolicy.site_id == principal.site_id,
            PrivacyPolicy.status == "published",
        )
        .with_for_update()
    ).first()
    latest_no = session.scalar(
        select(PrivacyPolicy.version_no)
        .where(PrivacyPolicy.site_id == principal.site_id)
        .order_by(PrivacyPolicy.version_no.desc())
        .limit(1)
    ) or 0
    before = None
    if previous is not None:
        before = {"version_no": previous.version_no, "body_sha256": sha256_text(previous.body_md)}
        previous.status = "superseded"
        previous.updated_by = principal.user_id
    policy = PrivacyPolicy(
        org_id=principal.org_id,
        site_id=principal.site_id,
        version_no=latest_no + 1,
        body_md=payload.body_md,
        status="published",
        published_at=_now(),
        created_by=principal.user_id,
        updated_by=principal.user_id,
    )
    session.add(policy)
    session.flush()
    record_audit(
        session,
        request,
        principal,
        action=Actions.ADMIN_PRIVACY_POLICY_PUBLISH,
        target_type="privacy_policy",
        target_id=str(policy.id),
        before=before,
        after={"version_no": policy.version_no, "body_sha256": sha256_text(policy.body_md)},
    )
    commit_with_audit_check(session, request)
    return {"id": str(policy.id), "version_no": policy.version_no, "status": policy.status}