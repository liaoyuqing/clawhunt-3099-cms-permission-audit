"""Split the audit trail into write and deny ledgers; add the replay key.

Revision ID: 0002_audit_ledgers
Revises: 0001_initial
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_audit_ledgers"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("site_audit_log", sa.Column("ledger", sa.String(8), nullable=False, server_default="write"))
    op.add_column("site_audit_log", sa.Column("event_id", sa.String(64), nullable=True))
    op.execute(
        "UPDATE site_audit_log SET event_id = replace(gen_random_uuid()::text, '-', '') WHERE event_id IS NULL"
    )
    op.alter_column("site_audit_log", "event_id", nullable=False)
    op.alter_column(
        "site_audit_log",
        "event_id",
        server_default=sa.text("replace(gen_random_uuid()::text, '-', '')"),
    )
    op.create_unique_constraint("uq_site_audit_log_event_id", "site_audit_log", ["event_id"])
    op.create_check_constraint("ck_site_audit_log_ledger", "site_audit_log", "ledger IN ('write', 'deny')")


def downgrade() -> None:
    op.drop_constraint("ck_site_audit_log_ledger", "site_audit_log", type_="check")
    op.drop_constraint("uq_site_audit_log_event_id", "site_audit_log", type_="unique")
    op.alter_column("site_audit_log", "event_id", server_default=None)
    op.drop_column("site_audit_log", "event_id")
    op.drop_column("site_audit_log", "ledger")
