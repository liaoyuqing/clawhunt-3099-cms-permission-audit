"""A broken audit sink must never rewrite the authorization response."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import text

from app.audit import AUDIT_WRITE_FAILURES, replay_audit_fallback
from tests.support import EDITOR_ID, audit_deny_count, audit_deny_rows, auth

VERSION_ID = "00000000-0000-0000-0000-000000000001"


def _approve(client, headers):
    return client.post("/api/site/content-versions/" + VERSION_ID + "/approve", headers=headers)


def _fallback_lines(path):
    file_path = Path(path)
    assert file_path.exists(), "the fallback channel must hold the refused audit row"
    return [json.loads(line) for line in file_path.read_text(encoding="utf-8").splitlines() if line.strip()]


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


def test_revoked_insert_still_returns_403_and_replays_the_deny_row(client, engine, schema, app_role):
    role, _ = app_role
    table = '"' + schema + '".site_audit_log'
    settings = client.app.state.settings
    fallback_path = settings.audit_fallback_path
    before_write = audit_deny_count(engine)
    with engine.connect() as conn:
        conn.execute(text("REVOKE INSERT ON TABLE " + table + ' FROM "' + role + '"'))
        conn.commit()
    try:
        response = _approve(client, auth(["site_editor"], EDITOR_ID))
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "permission_denied"
        assert response.headers.get("X-Audit-Trail") == "write-failed"
        records = _fallback_lines(settings.audit_fallback_path)
        denied = [record for record in records if record.get("target_id") == VERSION_ID]
        assert len(denied) == 1
        record = denied[0]
        assert record["ledger"] == "deny"
        assert record["action"] == "DENY"
        assert record["reason_code"] == "forbidden"
        assert record["result"] == "denied"
        assert record["actor_id"] == EDITOR_ID
        assert record["fallback_reason"]
        assert record["fallback_recorded_at"]
        event_id = record["event_id"]
        assert len(event_id) == 32 and all(char in "0123456789abcdef" for char in event_id)
    finally:
        with engine.connect() as conn:
            conn.execute(text("GRANT INSERT ON TABLE " + table + ' TO "' + role + '"'))
            conn.commit()

    session = client.app.state.session_factory()
    try:
        inserted = replay_audit_fallback(session, settings)
    finally:
        session.close()
    assert inserted == 1
    rows = audit_deny_rows(engine, target_id=VERSION_ID)
    assert len(rows) == 1
    assert rows[0]["event_id"] == event_id
    assert audit_deny_count(engine) == before_write + 1
    assert not Path(fallback_path).exists()

    # Idempotency: the same event_id replayed again inserts nothing.
    Path(fallback_path).write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
    session = client.app.state.session_factory()
    try:
        inserted_again = replay_audit_fallback(session, settings)
    finally:
        session.close()
    assert inserted_again == 0
    assert len(audit_deny_rows(engine, target_id=VERSION_ID)) == 1
