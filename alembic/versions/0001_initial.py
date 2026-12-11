"""Initial content, administration and audit schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_by", sa.String(64), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    ]


def upgrade() -> None:
    op.create_table(
        "content_item",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("slug", sa.String(160), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("current_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("site_id", "slug", name="uq_content_item_site_slug"),
    )
    op.create_index("ix_content_item_org_id", "content_item", ["org_id"])
    op.create_index("ix_content_item_site_id", "content_item", ["site_id"])

    op.create_table(
        "content_version",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("item_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("content_item.id"), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("submitted_by", sa.String(64), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewed_by", sa.String(64), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("item_id", "version_no", name="uq_content_version_no"),
    )
    op.create_index("ix_content_version_org_id", "content_version", ["org_id"])
    op.create_index("ix_content_version_site_id", "content_version", ["site_id"])

    op.create_table(
        "media_asset",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("item_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("content_item.id"), nullable=False),
        sa.Column("storage_key", sa.String(300), nullable=False),
        sa.Column("original_name", sa.String(200), nullable=False),
        sa.Column("content_type", sa.String(80), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("checksum_sha256", sa.String(64), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_media_asset_org_id", "media_asset", ["org_id"])
    op.create_index("ix_media_asset_site_id", "media_asset", ["site_id"])

    op.create_table(
        "visit_slot",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("capacity", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        *_timestamps(),
    )
    op.create_index("ix_visit_slot_org_id", "visit_slot", ["org_id"])
    op.create_index("ix_visit_slot_site_id", "visit_slot", ["site_id"])

    op.create_table(
        "lead_sync_job",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("external_ref", sa.String(120), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_lead_sync_job_org_id", "lead_sync_job", ["org_id"])
    op.create_index("ix_lead_sync_job_site_id", "lead_sync_job", ["site_id"])

    op.create_table(
        "membership_application",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("applicant_name", sa.String(120), nullable=False),
        sa.Column("company_name", sa.String(200), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="submitted"),
        *_timestamps(),
    )
    op.create_index("ix_membership_application_org_id", "membership_application", ["org_id"])
    op.create_index("ix_membership_application_site_id", "membership_application", ["site_id"])

    op.create_table(
        "privacy_policy",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("body_md", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="published"),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("site_id", "version_no", name="uq_privacy_policy_version"),
    )
    op.create_index("ix_privacy_policy_org_id", "privacy_policy", ["org_id"])
    op.create_index("ix_privacy_policy_site_id", "privacy_policy", ["site_id"])

    op.create_table(
        "site_role",
        sa.Column("code", sa.String(32), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
    )
    op.create_table(
        "site_permission",
        sa.Column("code", sa.String(64), primary_key=True),
        sa.Column("description", sa.String(200), nullable=False),
    )
    op.create_table(
        "site_role_permission",
        sa.Column("role_code", sa.String(32), sa.ForeignKey("site_role.code"), primary_key=True),
        sa.Column("permission_code", sa.String(64), sa.ForeignKey("site_permission.code"), primary_key=True),
    )

    op.create_table(
        "site_audit_log",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("actor_id", sa.String(64), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target_type", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("before_hash", sa.String(64), nullable=True),
        sa.Column("after_hash", sa.String(64), nullable=True),
        sa.Column("ip_hash", sa.String(64), nullable=False),
        sa.Column("result", sa.String(16), nullable=False, server_default="ok"),
        sa.Column("reason_code", sa.String(16), nullable=True),
        sa.CheckConstraint(
            "reason_code IS NULL OR reason_code IN ('forbidden', 'conflict', 'invalid_state', 'not_found')",
            name="ck_site_audit_log_reason",
        ),
        sa.Column("self_review", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("result IN ('ok', 'denied', 'rejected')", name="ck_site_audit_log_result"),
    )
    op.create_index("ix_site_audit_log_org_id", "site_audit_log", ["org_id"])
    op.create_index("ix_site_audit_log_site_id", "site_audit_log", ["site_id"])
    op.create_index("ix_site_audit_log_action", "site_audit_log", ["action"])

    op.create_table(
        "site_request_reject",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("site_id", sa.String(64), nullable=False),
        sa.Column("endpoint", sa.String(200), nullable=False),
        sa.Column("reason_code", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("reason_code IN ('invalid_request')", name="ck_site_request_reject_reason"),
    )
    op.create_index("ix_site_request_reject_org_id", "site_request_reject", ["org_id"])
    op.create_index("ix_site_request_reject_site_id", "site_request_reject", ["site_id"])
    op.create_index("ix_site_request_reject_created_at", "site_request_reject", ["created_at"])

    role_table = sa.table("site_role", sa.column("code", sa.String), sa.column("name", sa.String))
    permission_table = sa.table(
        "site_permission", sa.column("code", sa.String), sa.column("description", sa.String)
    )
    mapping_table = sa.table(
        "site_role_permission", sa.column("role_code", sa.String), sa.column("permission_code", sa.String)
    )

    op.bulk_insert(
        role_table,
        [
            {"code": "site_editor", "name": "site editor"},
            {"code": "site_reviewer", "name": "site reviewer"},
            {"code": "site_admin", "name": "site administrator"},
        ],
    )
    permissions = [
        ("content.draft.create", "create a content draft"),
        ("content.draft.update", "edit a draft or a rejected version"),
        ("content.media.upload", "upload media for a draft"),
        ("content.submit", "submit a version for review"),
        ("content.approve", "approve a version under review"),
        ("content.reject", "reject a version under review"),
        ("content.publish", "publish an approved version"),
        ("content.rollback", "roll a published item back to an earlier published version"),
        ("admin.visit_slot.update", "configure visit slots"),
        ("admin.lead_sync.retry", "retry a failed lead sync job"),
        ("admin.application.delete", "process (soft delete) a membership application"),
        ("admin.privacy_policy.publish", "publish a privacy policy version"),
    ]
    op.bulk_insert(permission_table, [{"code": code, "description": text} for code, text in permissions])

    editor = {
        "content.draft.create",
        "content.draft.update",
        "content.media.upload",
        "content.submit",
    }
    reviewer = {"content.approve", "content.reject", "content.publish", "content.rollback"}
    admin = {code for code, _ in permissions}
    rows = []
    for role_code, granted in (("site_editor", editor), ("site_reviewer", reviewer), ("site_admin", admin)):
        for permission_code in sorted(granted):
            rows.append({"role_code": role_code, "permission_code": permission_code})
    op.bulk_insert(mapping_table, rows)


def downgrade() -> None:
    for name in (
        "site_request_reject",
        "site_audit_log",
        "site_role_permission",
        "site_permission",
        "site_role",
        "privacy_policy",
        "membership_application",
        "lead_sync_job",
        "visit_slot",
        "media_asset",
        "content_version",
        "content_item",
    ):
        op.drop_table(name)