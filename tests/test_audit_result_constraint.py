"""The audit result column is constrained by the database, not by convention."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError


def test_result_column_rejects_values_outside_the_contract(app_engine, engine):
    statement = text(
        "INSERT INTO site_audit_log (id, org_id, site_id, actor_id, action, target_type, target_id, ip_hash, result) "
        "VALUES (gen_random_uuid(), :org_id, :site_id, :actor_id, 'draft.create', 'content_item', "
        ":target_id, repeat('a', 64), :result)"
    )
    values = {
        "org_id": "org-demo",
        "site_id": "site-demo",
        "actor_id": "editor-1",
        "target_id": "constraint-probe",
        "result": "unknown",
    }

    with pytest.raises(IntegrityError) as error:
        with app_engine.begin() as conn:
            conn.execute(statement, values)

    assert "ck_site_audit_log_result" in str(error.value)

    with app_engine.begin() as conn:
        conn.execute(statement, dict(values, result="ok"))
    with engine.connect() as conn:
        stored = conn.execute(
            text("SELECT count(*) FROM site_audit_log WHERE target_id = :target_id"),
            {"target_id": "constraint-probe"},
        ).scalar_one()
    assert stored == 1
