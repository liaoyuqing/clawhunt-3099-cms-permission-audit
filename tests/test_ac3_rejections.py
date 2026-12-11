"""AC3 layering: 422 lands in site_request_reject, 404/409 land in the audit trail."""

from __future__ import annotations

import uuid

from sqlalchemy import text

from app.permissions import Actions
from tests.support import (
    ADMIN_ID,
    EDITOR_ID,
    audit_count,
    audit_deny_count,
    audit_deny_rows,
    audit_rows,
    auth,
    unique_slug,
)


def request_reject_rows(engine) -> list[dict]:
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT endpoint, reason_code, org_id, site_id FROM site_request_reject ORDER BY created_at DESC")
        ).mappings().all()
    return [dict(row) for row in rows]


def request_reject_count(engine) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM site_request_reject")).scalar_one())


def test_validation_rejection_skips_audit_and_records_request_reject(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    before_audit = audit_count(engine, Actions.CONTENT_DRAFT_CREATE)
    before_deny = audit_deny_count(engine)
    before_reject = request_reject_count(engine)

    response = client.post("/api/site/content-items", headers=editor, json={"title": "missing slug"})

    assert response.status_code == 422
    assert audit_count(engine, Actions.CONTENT_DRAFT_CREATE) == before_audit
    assert audit_deny_count(engine) == before_deny
    assert request_reject_count(engine) == before_reject + 1
    row = request_reject_rows(engine)[0]
    assert row["reason_code"] == "invalid_request"
    assert row["endpoint"] == "POST /api/site/content-items"


def test_not_found_rejection_records_one_rejected_row_with_reason(client, engine):
    admin = auth(["site_admin"], ADMIN_ID)
    missing_id = str(uuid.uuid4())
    before_write = audit_count(engine, Actions.CONTENT_DRAFT_UPDATE)
    before_deny = audit_deny_count(engine)

    response = client.patch(
        "/api/site/content-items/" + missing_id,
        headers=admin,
        json={"title": "missing"},
    )

    assert response.status_code == 404
    assert audit_count(engine, Actions.CONTENT_DRAFT_UPDATE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, reason_code="not_found", target_id=missing_id)
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "rejected"
    assert rows[0]["reason_code"] == "not_found"


def test_conflict_rejection_records_conflict_reason(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    slug = unique_slug("conflict")
    first = client.post("/api/site/content-items", headers=editor, json={"slug": slug, "title": "first", "body": "one"})
    assert first.status_code == 201, first.text
    before_write = audit_count(engine, Actions.CONTENT_DRAFT_CREATE)
    before_deny = audit_deny_count(engine)

    response = client.post("/api/site/content-items", headers=editor, json={"slug": slug, "title": "second", "body": "two"})

    assert response.status_code == 409
    assert audit_count(engine, Actions.CONTENT_DRAFT_CREATE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, reason_code="conflict")
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "rejected"
    assert rows[0]["reason_code"] == "conflict"


def test_invalid_state_rejection_records_invalid_state_reason(client, engine):
    admin = auth(["site_admin"], ADMIN_ID)
    editor = auth(["site_editor"], EDITOR_ID)
    item = client.post("/api/site/content-items", headers=editor, json={"slug": unique_slug("state"), "title": "s", "body": "b"})
    assert item.status_code == 201, item.text
    version_id = item.json()["version_id"]
    before_write = audit_count(engine, Actions.CONTENT_PUBLISH)
    before_deny = audit_deny_count(engine)

    response = client.post("/api/site/content-versions/" + version_id + "/publish", headers=admin)

    assert response.status_code == 409
    assert audit_count(engine, Actions.CONTENT_PUBLISH) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, reason_code="invalid_state", target_id=version_id)
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["reason_code"] == "invalid_state"


def test_forbidden_call_is_denied_and_keeps_forbidden_reason(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    item = client.post("/api/site/content-items", headers=editor, json={"slug": unique_slug("den"), "title": "d", "body": "b"})
    version_id = item.json()["version_id"]
    before_write = audit_count(engine, Actions.CONTENT_APPROVE)
    before_deny = audit_deny_count(engine)

    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=editor)

    assert response.status_code == 403
    assert audit_count(engine, Actions.CONTENT_APPROVE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, reason_code="forbidden", target_id=version_id)
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "denied"
    assert rows[0]["reason_code"] == "forbidden"


def test_successful_write_has_no_reason_code(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    response = client.post("/api/site/content-items", headers=editor, json={"slug": unique_slug("ok"), "title": "t", "body": "b"})

    assert response.status_code == 201
    rows = audit_rows(engine, Actions.CONTENT_DRAFT_CREATE, response.json()["id"])
    assert rows[0]["result"] == "ok"
    assert rows[0]["reason_code"] is None
