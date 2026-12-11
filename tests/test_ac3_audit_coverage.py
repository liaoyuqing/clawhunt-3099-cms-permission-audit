"""AC3: every back-office write endpoint appends exactly one audit row."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import pytest

from app.permissions import Actions
from tests.seed import build_seed
from tests.support import (
    ADMIN_ID,
    EDITOR_ID,
    PNG_BYTES,
    REVIEWER2_ID,
    audit_count,
    audit_deny_count,
    audit_rows,
    unique_slug,
)

SEED_PROFILE = {
    Actions.CONTENT_DRAFT_CREATE: "none",
    Actions.CONTENT_DRAFT_UPDATE: "draft",
    Actions.CONTENT_MEDIA_UPLOAD: "media",
    Actions.CONTENT_SUBMIT: "submit",
    Actions.CONTENT_APPROVE: "approve",
    Actions.CONTENT_REJECT: "reject",
    Actions.CONTENT_PUBLISH: "publish",
    Actions.CONTENT_ROLLBACK: "rollback",
    Actions.ADMIN_VISIT_SLOT_UPDATE: "slot",
    Actions.ADMIN_LEAD_SYNC_RETRY: "job",
    Actions.ADMIN_APPLICATION_DELETE: "application",
    Actions.ADMIN_PRIVACY_POLICY_PUBLISH: "none",
}


def _seed(client, engine, case):
    return build_seed(client, engine, profile=SEED_PROFILE[case.action])


@dataclass(frozen=True)
class WriteCase:
    name: str
    method: str
    template: str
    action: str
    target_type: str
    actor: str
    build_request: Callable[[dict], dict]
    target_id: Callable[[dict, dict], str]
    expect_before: bool


CASES: tuple[WriteCase, ...] = (
    WriteCase(
        name="draft-create",
        method="post",
        template="/api/site/content-items",
        action=Actions.CONTENT_DRAFT_CREATE,
        target_type="content_item",
        actor="editor",
        build_request=lambda seed: {
            "json": {"slug": unique_slug("ac3"), "title": "audit page", "body": "audit body"}
        },
        target_id=lambda seed, body: body["id"],
        expect_before=False,
    ),
    WriteCase(
        name="draft-update",
        method="patch",
        template="/api/site/content-items/{draft_item_id}",
        action=Actions.CONTENT_DRAFT_UPDATE,
        target_type="content_item",
        actor="editor",
        build_request=lambda seed: {"json": {"title": "renamed page"}},
        target_id=lambda seed, body: seed["draft_item_id"],
        expect_before=True,
    ),
    WriteCase(
        name="media-upload",
        method="post",
        template="/api/site/content-items/{media_item_id}/media",
        action=Actions.CONTENT_MEDIA_UPLOAD,
        target_type="media_asset",
        actor="editor",
        build_request=lambda seed: {"files": {"file": ("pixel.png", PNG_BYTES, "image/png")}},
        target_id=lambda seed, body: body["id"],
        expect_before=False,
    ),
    WriteCase(
        name="content-submit",
        method="post",
        template="/api/site/content-items/{draft_item_id}/submit",
        action=Actions.CONTENT_SUBMIT,
        target_type="content_version",
        actor="editor",
        build_request=lambda seed: {},
        target_id=lambda seed, body: seed["draft_version_id"],
        expect_before=True,
    ),
    WriteCase(
        name="content-approve",
        method="post",
        template="/api/site/content-versions/{pending_version_id}/approve",
        action=Actions.CONTENT_APPROVE,
        target_type="content_version",
        actor="admin",
        build_request=lambda seed: {},
        target_id=lambda seed, body: seed["pending_version_id"],
        expect_before=True,
    ),
    WriteCase(
        name="content-reject",
        method="post",
        template="/api/site/content-versions/{reject_version_id}/reject",
        action=Actions.CONTENT_REJECT,
        target_type="content_version",
        actor="admin",
        build_request=lambda seed: {"json": {"note": "missing source"}},
        target_id=lambda seed, body: seed["reject_version_id"],
        expect_before=True,
    ),
    WriteCase(
        name="content-publish",
        method="post",
        template="/api/site/content-versions/{publish_version_id}/publish",
        action=Actions.CONTENT_PUBLISH,
        target_type="content_version",
        actor="admin",
        build_request=lambda seed: {},
        target_id=lambda seed, body: seed["publish_version_id"],
        expect_before=True,
    ),
    WriteCase(
        name="content-rollback",
        method="post",
        template="/api/site/content-items/{rollback_item_id}/rollback",
        action=Actions.CONTENT_ROLLBACK,
        target_type="content_item",
        actor="admin",
        build_request=lambda seed: {"json": {"version_id": seed["rollback_version_id"]}},
        target_id=lambda seed, body: seed["rollback_item_id"],
        expect_before=True,
    ),
    WriteCase(
        name="visit-slot-update",
        method="put",
        template="/api/site/admin/visit-slots/{slot_id}",
        action=Actions.ADMIN_VISIT_SLOT_UPDATE,
        target_type="visit_slot",
        actor="admin",
        build_request=lambda seed: {
            "json": {
                "name": "open day updated",
                "start_at": "2030-01-01T10:00:00+00:00",
                "end_at": "2030-01-01T12:00:00+00:00",
                "capacity": 30,
                "active": False,
            }
        },
        target_id=lambda seed, body: seed["slot_id"],
        expect_before=True,
    ),
    WriteCase(
        name="lead-sync-retry",
        method="post",
        template="/api/site/admin/lead-sync/{job_id}/retry",
        action=Actions.ADMIN_LEAD_SYNC_RETRY,
        target_type="lead_sync_job",
        actor="admin",
        build_request=lambda seed: {},
        target_id=lambda seed, body: seed["job_id"],
        expect_before=True,
    ),
    WriteCase(
        name="application-delete",
        method="post",
        template="/api/site/admin/applications/{application_id}/delete",
        action=Actions.ADMIN_APPLICATION_DELETE,
        target_type="membership_application",
        actor="admin",
        build_request=lambda seed: {},
        target_id=lambda seed, body: seed["application_id"],
        expect_before=True,
    ),
    WriteCase(
        name="privacy-policy-publish",
        method="post",
        template="/api/site/admin/privacy-policies",
        action=Actions.ADMIN_PRIVACY_POLICY_PUBLISH,
        target_type="privacy_policy",
        actor="admin",
        build_request=lambda seed: {"json": {"body_md": "# privacy policy revision"}},
        target_id=lambda seed, body: body["id"],
        expect_before=False,
    ),
)

IDS = [case.name for case in CASES]


def _path(case: WriteCase, seed: dict) -> str:
    return case.template.format(**seed)


def _actor_id(case: WriteCase) -> str:
    return ADMIN_ID if case.actor == "admin" else EDITOR_ID


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_write_endpoint_appends_exactly_one_audit_row(client, engine, case):
    seed = _seed(client, engine, case)
    before = audit_count(engine, case.action)

    response = client.request(
        case.method,
        _path(case, seed),
        headers=seed[case.actor],
        **case.build_request(seed),
    )

    assert response.status_code < 300, response.text
    target_id = case.target_id(seed, response.json())
    rows = audit_rows(engine, case.action, target_id)
    assert len(rows) == 1, rows
    row = rows[0]
    assert audit_count(engine, case.action) == before + 1
    assert row["actor_id"] == _actor_id(case)
    assert row["result"] == "ok"
    assert row["target_type"] == case.target_type
    assert row["target_id"] == target_id
    assert len(row["ip_hash"]) == 64
    if case.expect_before:
        assert row["before_hash"] and len(row["before_hash"]) == 64
    else:
        assert row["before_hash"] is None
    assert row["after_hash"] and len(row["after_hash"]) == 64
    assert row["self_review"] is False


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_write_endpoint_denies_and_appends_one_denied_audit_row(client, engine, case):
    seed = _seed(client, engine, case)
    headers = seed["reviewer"] if case.actor == "editor" else seed["editor"]
    before_write = audit_count(engine, case.action)
    before_deny = audit_deny_count(engine)
    names = __import__("re").findall(r"\{([a-z_]+)\}", case.template)
    expected_target_id = str(seed[names[0]]) if names else ""

    response = client.request(
        case.method,
        _path(case, seed),
        headers=headers,
        **case.build_request(seed),
    )

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "permission_denied"
    assert detail["required_action"] == case.action
    assert audit_count(engine, case.action) == before_write
    assert audit_deny_count(engine) == before_deny + 1

    expected_actor = REVIEWER2_ID if case.actor == "editor" else EDITOR_ID
    rows = [
        row
        for row in audit_rows(engine, action="DENY", target_id=expected_target_id, ledger="deny")
        if row["actor_id"] == expected_actor and row["target_type"] == case.target_type
    ]
    assert len(rows) == 1, rows
    row = rows[0]
    assert row["ledger"] == "deny"
    assert row["result"] == "denied"
    assert row["actor_id"] == expected_actor
    assert row["target_type"] == case.target_type
    assert row["target_id"] == expected_target_id
    assert len(row["ip_hash"]) == 64
    assert row["before_hash"] is None
    assert row["after_hash"] is None
    assert row["self_review"] is False


def _shape(path: str) -> str:
    import re

    return re.sub(r"\{[^}]+\}", "{}", path)


def test_case_table_covers_every_site_write_route(client):
    spec = client.app.openapi()
    actual = {
        (method.upper(), _shape(path))
        for path, operations in spec["paths"].items()
        if path.startswith("/api/site")
        for method in operations
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
    }
    covered = {(case.method.upper(), _shape(case.template)) for case in CASES}
    assert actual == covered
