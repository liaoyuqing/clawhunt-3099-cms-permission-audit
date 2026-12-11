"""A broken audit sink must never rewrite the authorization response."""

from __future__ import annotations

from sqlalchemy import text

from app.audit import AUDIT_WRITE_FAILURES
from tests.support import EDITOR_ID, auth

VERSION_ID = "00000000-0000-0000-0000-000000000001"


def _approve(client, headers):
    return client.post("/api/site/content-versions/" + VERSION_ID + "/approve", headers=headers)


def test_stubbed_audit_failure_still_returns_403(client, monkeypatch):
    import app.permissions as permissions

    def failing_audit(*args, **kwargs):
        raise RuntimeError("audit table unavailable")

    monkeypatch.setattr(permissions, "record_audit", failing_audit)
    before = AUDIT_WRITE_FAILURES["total"]
    response = _approve(client, auth(["site_editor"], EDITOR_ID))
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "permission_denied"
    assert response.headers.get("X-Audit-Trail") == "write-failed"
    assert AUDIT_WRITE_FAILURES["total"] == before + 1


def test_revoked_insert_still_returns_403(client, engine, schema, app_role):
    role, _ = app_role
    table = '"' + schema + '".site_audit_log'
    with engine.connect() as conn:
        conn.execute(text("REVOKE INSERT ON TABLE " + table + ' FROM "' + role + '"'))
        conn.commit()
    try:
        response = _approve(client, auth(["site_editor"], EDITOR_ID))
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "permission_denied"
        assert response.headers.get("X-Audit-Trail") == "write-failed"
    finally:
        with engine.connect() as conn:
            conn.execute(text("GRANT INSERT ON TABLE " + table + ' TO "' + role + '"'))
            conn.commit()
