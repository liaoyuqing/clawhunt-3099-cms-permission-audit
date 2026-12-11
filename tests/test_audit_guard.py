"""The commit guard rejects zero or two audit rows before commit."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.audit import commit_with_audit_check, record_audit
from app.iam import Principal
from app.models import ContentItem


def _request(client):
    return SimpleNamespace(
        scope={"state": {}},
        app=client.app,
        client=SimpleNamespace(host="test"),
        path_params={},
    )


def _principal() -> Principal:
    return Principal(user_id="tester", org_id="org-demo", site_id="site-demo", roles=frozenset({"site_admin"}))


def _item(slug: str) -> ContentItem:
    return ContentItem(
        org_id="org-demo",
        site_id="site-demo",
        slug=slug,
        title="guard probe",
        status="draft",
        created_by="tester",
        updated_by="tester",
    )


def test_guard_rejects_zero_or_two_audit_rows_without_persisting(client, engine):
    for count in (0, 2):
        session = client.app.state.session_factory()
        request = _request(client)
        slug = "guard-" + uuid.uuid4().hex[:10]
        item = _item(slug)
        session.add(item)
        session.flush()
        for index in range(count):
            record_audit(
                session,
                request,
                _principal(),
                action="probe.audit",
                target_type="content_item",
                target_id=str(item.id),
                after={"index": index},
            )
        with pytest.raises(HTTPException) as error:
            commit_with_audit_check(session, request)
        assert error.value.status_code == 500
        assert error.value.detail["code"] == "audit_invariant_violation"
        session.rollback()
        session.close()
        with engine.connect() as conn:
            from sqlalchemy import text

            assert conn.execute(text("SELECT count(*) FROM content_item WHERE slug = :slug"), {"slug": slug}).scalar_one() == 0
            assert conn.execute(text("SELECT count(*) FROM site_audit_log WHERE target_id = :target"), {"target": str(item.id)}).scalar_one() == 0


def test_guard_commits_with_exactly_one_audit_row(client, engine):
    session = client.app.state.session_factory()
    request = _request(client)
    slug = "guard-ok-" + uuid.uuid4().hex[:10]
    item = _item(slug)
    session.add(item)
    session.flush()
    record_audit(
        session,
        request,
        _principal(),
        action="probe.ok",
        target_type="content_item",
        target_id=str(item.id),
        after={"ok": True},
    )
    commit_with_audit_check(session, request)
    session.close()
    with engine.connect() as conn:
        from sqlalchemy import text

        assert conn.execute(text("SELECT count(*) FROM content_item WHERE slug = :slug"), {"slug": slug}).scalar_one() == 1
        assert conn.execute(text("SELECT count(*) FROM site_audit_log WHERE target_id = :target"), {"target": str(item.id)}).scalar_one() == 1