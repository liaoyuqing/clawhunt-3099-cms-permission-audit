"""Offline acceptance checks: no PostgreSQL and no SITE_TEST_DB_URL."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.audit import audit_count_ok, record_audit
from app.permissions import ALL_ACTIONS, Actions, require_site_permission
from app.routers.content import _enforce_self_review, self_review_allowed
from scripts.offline_selfcheck import FakeSession, _principal, _request
from tests.test_ac3_audit_coverage import CASES


def test_ac1_editor_approve_denied_offline():
    session = FakeSession()
    request = _request()
    dependency = require_site_permission(Actions.CONTENT_APPROVE)
    with pytest.raises(HTTPException) as error:
        asyncio.run(dependency(request, principal=_principal(("site_editor",)), session=session))

    assert error.value.status_code == 403
    assert error.value.detail["code"] == "permission_denied"
    assert len(session.rows) == 1
    assert session.rows[0].result == "denied"
    assert session.rows[0].actor_id == "user-a"


def test_ac2_self_review_denied_and_marked_offline():
    version = type("Version", (), {"id": uuid.uuid4(), "submitted_by": "user-a"})()
    session = FakeSession()
    request = _request()
    with pytest.raises(HTTPException) as error:
        _enforce_self_review(
            request.app.state.settings,
            version,
            "user-a",
            request=request,
            session=session,
            principal=_principal(),
            action=Actions.CONTENT_APPROVE,
        )

    assert error.value.status_code == 403
    assert error.value.detail["code"] == "self_review_forbidden"
    assert len(session.rows) == 1
    assert session.rows[0].result == "denied"
    assert session.rows[0].self_review is True
    assert self_review_allowed(allow_self_review=True, submitted_by="user-a", actor_id="user-a") is True


def test_ac3_twelve_writes_and_one_row_invariant_offline():
    write_actions = set(ALL_ACTIONS)
    case_actions = {case.action for case in CASES}
    assert len(write_actions) == 12
    assert case_actions == write_actions

    session = FakeSession()
    request = _request()
    record_audit(session, request, _principal(), action="probe", target_type="probe", target_id="1")
    assert audit_count_ok(len(session.rows)) is True
    record_audit(session, request, _principal(), action="probe", target_type="probe", target_id="1")
    assert audit_count_ok(len(session.rows)) is False
    assert audit_count_ok(0) is False


def test_ac4_static_privileges_are_revoked_offline():
    source = (Path(__file__).resolve().parents[1] / "ops" / "grant_app_role.py").read_text(encoding="utf-8")
    assert "REVOKE ALL ON TABLE" in source
    assert "GRANT INSERT ON TABLE" in source
    assert "GRANT INSERT, SELECT" not in source
    assert "GRANT SELECT ON TABLE" not in source
    assert "REVOKE SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER" in source
    assert "REVOKE USAGE, CREATE ON SCHEMA public" in source