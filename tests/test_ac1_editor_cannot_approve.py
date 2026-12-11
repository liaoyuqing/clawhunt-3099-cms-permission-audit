"""AC1: site_editor calling approve is rejected with 403."""

from __future__ import annotations

import pytest

from app.permissions import Actions
from tests.seed import build_seed
from tests.support import (
    ADMIN_ID,
    EDITOR_ID,
    approve_version,
    audit_count,
    audit_deny_count,
    audit_deny_rows,
    auth,
    create_item,
    publish_version,
    submit_version,
)


def test_editor_approve_returns_403(client, engine):
    seed = build_seed(client, engine)
    before_write = audit_count(engine, Actions.CONTENT_APPROVE)
    before_deny = audit_deny_count(engine)

    response = client.post(
        "/api/site/content-versions/" + seed["pending_version_id"] + "/approve",
        headers=seed["editor"],
    )

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "permission_denied"
    assert detail["required_action"] == Actions.CONTENT_APPROVE
    assert audit_count(engine, Actions.CONTENT_APPROVE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, target_id=seed["pending_version_id"])
    assert len(rows) == 1
    assert rows[0]["ledger"] == "deny"
    assert rows[0]["action"] == "DENY"
    assert rows[0]["result"] == "denied"


@pytest.mark.parametrize("case", ["own", "other", "published"])
def test_site_editor_approve_is_403_for_any_version(client, engine, case):
    """AC1 covers an editor approving their own, another editor's, or a published version."""
    editor = auth(["site_editor"], EDITOR_ID)
    other_editor = auth(["site_editor"], "editor-2")
    admin = auth(["site_admin"], ADMIN_ID)
    owner = other_editor if case == "other" else editor

    item = create_item(client, owner, title=case + " page")
    version_id = submit_version(client, owner, item["id"])["version_id"]
    if case == "published":
        approve_version(client, admin, version_id)
        publish_version(client, admin, version_id)

    before_write = audit_count(engine, Actions.CONTENT_APPROVE)
    before_deny = audit_deny_count(engine)
    response = client.post(
        "/api/site/content-versions/" + version_id + "/approve",
        headers=editor,
    )

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "permission_denied"
    assert detail["required_action"] == Actions.CONTENT_APPROVE
    assert audit_count(engine, Actions.CONTENT_APPROVE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, target_id=version_id)
    assert len(rows) == 1
    assert rows[0]["actor_id"] == EDITOR_ID
