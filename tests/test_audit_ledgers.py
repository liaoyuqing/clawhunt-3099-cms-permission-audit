"""The two ledgers stay disjoint: writes and refusals are counted separately."""

from __future__ import annotations

from sqlalchemy import text

from app.permissions import Actions
from tests.support import (
    EDITOR_ID,
    audit_count,
    audit_deny_count,
    audit_deny_rows,
    audit_rows,
    auth,
    unique_slug,
)


def _reject_count(engine) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM site_request_reject")).scalar_one())


def test_successful_write_lands_in_the_write_ledger_only(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    before_deny = audit_deny_count(engine)
    response = client.post(
        "/api/site/content-items",
        headers=editor,
        json={"slug": unique_slug("ledger"), "title": "t", "body": "b"},
    )
    assert response.status_code == 201, response.text
    item_id = response.json()["id"]
    rows = audit_rows(engine, Actions.CONTENT_DRAFT_CREATE, item_id)
    assert len(rows) == 1
    assert rows[0]["ledger"] == "write" and rows[0]["action"] == Actions.CONTENT_DRAFT_CREATE
    assert rows[0]["result"] == "ok"
    assert audit_deny_count(engine) == before_deny
    assert audit_deny_rows(engine, target_id=item_id) == []


def test_refusal_lands_in_the_deny_ledger_only(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    item = client.post(
        "/api/site/content-items",
        headers=editor,
        json={"slug": unique_slug("deny"), "title": "t", "body": "b"},
    )
    assert item.status_code == 201, item.text
    version_id = item.json()["version_id"]
    before_write = audit_count(engine, Actions.CONTENT_APPROVE)
    before_deny = audit_deny_count(engine)
    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=editor)
    assert response.status_code == 403, response.text
    assert audit_count(engine, Actions.CONTENT_APPROVE) == before_write
    assert audit_deny_count(engine) == before_deny + 1
    rows = audit_deny_rows(engine, target_id=version_id)
    assert len(rows) == 1
    assert rows[0]["ledger"] == "deny" and rows[0]["action"] == "DENY"
    assert rows[0]["reason_code"] == "forbidden"


def test_validation_rejection_is_in_neither_ledger(client, engine):
    editor = auth(["site_editor"], EDITOR_ID)
    before_write = audit_count(engine)
    before_deny = audit_deny_count(engine)
    before_reject = _reject_count(engine)
    response = client.post("/api/site/content-items", headers=editor, json={"title": "missing slug"})
    assert response.status_code == 422
    assert audit_count(engine) == before_write
    assert audit_deny_count(engine) == before_deny
    assert _reject_count(engine) == before_reject + 1
