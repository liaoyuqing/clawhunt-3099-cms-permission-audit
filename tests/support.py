"""Test helpers: signed IAM tokens, DB inspection and fixtures data."""

from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.iam import issue_token

ORG_ID = "org-demo"
SITE_ID = "site-demo"
ADMIN_ID = "admin-1"
EDITOR_ID = "editor-1"
REVIEWER_ID = "reviewer-1"
REVIEWER2_ID = "reviewer-2"
TEST_SECRET = os.environ.setdefault("SITE_TEST_IAM_SECRET", uuid.uuid4().hex)
TEST_SALT = os.environ.setdefault("SITE_TEST_AUDIT_SALT", uuid.uuid4().hex)
ADMIN_DB_URL = os.environ.get("SITE_TEST_ADMIN_DB_URL") or os.environ.get("SITE_TEST_DB_URL", "")

PNG_BYTES = bytes.fromhex("89504e470d0a1a0a") + b"\x00" * 24


def auth(roles, user_id, *, org_id=ORG_ID, site_id=SITE_ID, signing_key=TEST_SECRET, expires_in=3600, role=None) -> dict:
    ordered = list(roles)
    claims = {
        "role": role if role is not None else ordered[0],
        "sub": user_id,
        "org_id": org_id,
        "site_id": site_id,
        "roles": list(roles),
        "exp": int(time.time()) + expires_in,
        "iat": int(time.time()),
    }
    return {"X-IAM-Token": issue_token(claims, signing_key)}


def unique_slug(prefix: str = "item") -> str:
    return prefix + "-" + uuid.uuid4().hex[:10]


AUDIT_COLUMNS = (
    "ledger, event_id, actor_id, action, target_type, target_id,"
    " before_hash, after_hash, ip_hash, result, reason_code, self_review"
)


def audit_rows(
    engine,
    action: str | None = None,
    target_id: str | None = None,
    ledger: str | None = None,
    reason_code: str | None = None,
) -> list[dict]:
    sql = "SELECT " + AUDIT_COLUMNS + " FROM site_audit_log"
    clauses = []
    params: dict = {}
    if action:
        clauses.append("action = :action")
        params["action"] = action
    if target_id is not None:
        clauses.append("target_id = :target_id")
        params["target_id"] = target_id
    if ledger:
        clauses.append("ledger = :ledger")
        params["ledger"] = ledger
    if reason_code:
        clauses.append("reason_code = :reason_code")
        params["reason_code"] = reason_code
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC"
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(text(sql), params).mappings().all()]


def audit_count(engine, action: str | None = None) -> int:
    """Count write-ledger rows only: a refusal never counts as a write."""
    sql = "SELECT count(*) FROM site_audit_log WHERE ledger = 'write'"
    params: dict = {}
    if action:
        sql += " AND action = :action"
        params["action"] = action
    with engine.connect() as conn:
        return int(conn.execute(text(sql), params).scalar_one())


def audit_total_count(engine) -> int:
    """Every audit row, both ledgers: AC3 counts one row per write call."""
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM site_audit_log")).scalar_one())


def audit_ledger_counts(engine) -> dict:
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT ledger, count(*) AS n FROM site_audit_log GROUP BY ledger")).mappings().all()
    counts = {"write": 0, "deny": 0}
    counts.update({str(row["ledger"]): int(row["n"]) for row in rows})
    return counts


def request_reject_count(engine) -> int:
    """Rows in site_request_reject: requests stopped before the write layer (422)."""
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM site_request_reject")).scalar_one())


def audit_deny_rows(
    engine,
    reason_code: str | None = None,
    target_id: str | None = None,
) -> list[dict]:
    return audit_rows(engine, action="DENY", target_id=target_id, ledger="deny", reason_code=reason_code)


def audit_deny_count(engine, reason_code: str | None = None) -> int:
    sql = "SELECT count(*) FROM site_audit_log WHERE ledger = 'deny'"
    params: dict = {}
    if reason_code:
        sql += " AND reason_code = :reason_code"
        params["reason_code"] = reason_code
    with engine.connect() as conn:
        return int(conn.execute(text(sql), params).scalar_one())


def insert_slot(engine) -> str:
    slot_id = uuid.uuid4()
    start = datetime.now(timezone.utc) + timedelta(days=1)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO visit_slot (id, org_id, site_id, name, start_at, end_at, capacity, active,"
                " created_at, created_by, updated_at, updated_by)"
                " VALUES (:id, :org, :site, :name, :start_at, :end_at, 20, true, now(), 'seed', now(), 'seed')"
            ),
            {"id": slot_id, "org": ORG_ID, "site": SITE_ID, "name": "open day", "start_at": start, "end_at": start + timedelta(hours=2)},
        )
    return str(slot_id)


def insert_lead_job(engine) -> str:
    job_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO lead_sync_job (id, org_id, site_id, external_ref, status, attempts, last_error,"
                " created_at, created_by, updated_at, updated_by)"
                " VALUES (:id, :org, :site, 'crm-batch-1', 'failed', 1, 'timeout', now(), 'seed', now(), 'seed')"
            ),
            {"id": job_id, "org": ORG_ID, "site": SITE_ID},
        )
    return str(job_id)


def insert_application(engine) -> str:
    application_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO membership_application (id, org_id, site_id, applicant_name, company_name, status,"
                " created_at, created_by, updated_at, updated_by)"
                " VALUES (:id, :org, :site, 'sample applicant', 'sample company', 'submitted', now(), 'seed', now(), 'seed')"
            ),
            {"id": application_id, "org": ORG_ID, "site": SITE_ID},
        )
    return str(application_id)


def create_item(client, headers, *, title: str = "sample page", body: str = "sample body") -> dict:
    response = client.post(
        "/api/site/content-items",
        headers=headers,
        json={"slug": unique_slug(), "title": title, "body": body},
    )
    assert response.status_code == 201, response.text
    return response.json()


def submit_version(client, headers, item_id: str) -> dict:
    response = client.post("/api/site/content-items/" + item_id + "/submit", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def approve_version(client, headers, version_id: str) -> dict:
    response = client.post("/api/site/content-versions/" + version_id + "/approve", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def publish_version(client, headers, version_id: str) -> dict:
    response = client.post("/api/site/content-versions/" + version_id + "/publish", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def seed_content(client, engine) -> dict:
    """Seed one content lifecycle for a single test case."""
    from tests.seed import build_seed

    return build_seed(client, engine)
