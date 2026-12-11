"""AC2: a version cannot be reviewed by the user who submitted it."""

from __future__ import annotations

from app.permissions import Actions
from tests.support import (
    ADMIN_ID,
    EDITOR_ID,
    REVIEWER2_ID,
    audit_deny_rows,
    audit_rows,
    auth,
    create_item,
    submit_version,
)


def _own_version(client, headers):
    item = create_item(client, headers, title="self review page")
    submitted = submit_version(client, headers, item["id"])
    return submitted["version_id"]


def test_admin_cannot_approve_own_submission(client, engine):
    admin = auth(["site_admin"], ADMIN_ID)
    version_id = _own_version(client, admin)

    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=admin)

    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "self_review_forbidden"
    rows = audit_deny_rows(engine, target_id=version_id)
    assert len(rows) == 1
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "denied"
    assert rows[0]["self_review"] is True
    assert rows[0]["actor_id"] == ADMIN_ID


def test_admin_with_stacked_editor_role_still_cannot_self_review(client, engine):
    admin = auth(["site_editor", "site_admin"], ADMIN_ID)
    version_id = _own_version(client, admin)

    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=admin)

    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "self_review_forbidden"
    rows = audit_deny_rows(engine, target_id=version_id)
    assert len(rows) == 1
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "denied"
    assert rows[0]["self_review"] is True
    assert rows[0]["actor_id"] == ADMIN_ID


def test_different_reviewer_can_approve(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    reviewer = auth(["site_reviewer"], REVIEWER2_ID)
    version_id = _own_version(client, editor)

    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=reviewer)

    assert response.status_code == 200, response.text
    assert response.json()["self_review"] is False
    rows = audit_rows(engine, Actions.CONTENT_APPROVE, version_id)
    assert len(rows) == 1
    assert rows[0]["self_review"] is False
    assert rows[0]["actor_id"] == REVIEWER2_ID


def test_self_review_allowed_and_marked_when_flag_enabled(client_allow_self_review, engine):
    client = client_allow_self_review
    admin = auth(["site_admin"], ADMIN_ID)
    version_id = _own_version(client, admin)

    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=admin)

    assert response.status_code == 200, response.text
    assert response.json()["self_review"] is True
    rows = audit_rows(engine, Actions.CONTENT_APPROVE, version_id)
    assert len(rows) == 1
    assert rows[0]["self_review"] is True
