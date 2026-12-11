"""site_admin keeps the editing actions too: the matrix must be explicit."""

from __future__ import annotations

from app.permissions import ALL_ACTIONS, ROLE_PERMISSIONS, Actions
from tests.support import ADMIN_ID, auth, audit_rows, unique_slug


def test_site_admin_holds_every_action_including_editing():
    admin = set(ROLE_PERMISSIONS["site_admin"])
    assert len(ALL_ACTIONS) == 12
    assert admin == set(ALL_ACTIONS)
    for action in (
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
    ):
        assert action in admin
    assert len(ROLE_PERMISSIONS["site_editor"]) == 4
    assert len(ROLE_PERMISSIONS["site_reviewer"]) == 4
    assert Actions.CONTENT_DRAFT_CREATE not in ROLE_PERMISSIONS["site_reviewer"]
    assert Actions.CONTENT_APPROVE not in ROLE_PERMISSIONS["site_editor"]


def test_site_admin_can_create_a_draft(client, engine):
    admin = auth(["site_admin"], ADMIN_ID)
    response = client.post(
        "/api/site/content-items",
        headers=admin,
        json={"slug": unique_slug("admin-draft"), "title": "admin draft", "body": "draft by admin"},
    )
    assert response.status_code == 201, response.text
    rows = audit_rows(engine, Actions.CONTENT_DRAFT_CREATE, response.json()["id"])
    assert len(rows) == 1 and rows[0]["result"] == "ok"
    assert rows[0]["actor_id"] == ADMIN_ID
