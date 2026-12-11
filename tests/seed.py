"""Build content and administration data for one test case."""

from __future__ import annotations

from tests.support import (
    ADMIN_ID,
    EDITOR_ID,
    REVIEWER2_ID,
    SITE_ID,
    approve_version,
    auth,
    create_item,
    insert_application,
    insert_lead_job,
    insert_slot,
    publish_version,
    submit_version,
)


def _base() -> dict:
    return {
        "admin": auth(["site_admin"], ADMIN_ID),
        "editor": auth(["site_editor"], EDITOR_ID),
        "reviewer": auth(["site_reviewer"], REVIEWER2_ID),
        "site_id": SITE_ID,
    }


def build_seed(client, engine, profile: str | None = None) -> dict:
    """Build only the objects a case needs unless profile is None (full lifecycle)."""
    seed = _base()
    admin = seed["admin"]
    editor = seed["editor"]

    if profile == "none":
        return seed
    if profile in ("draft", "submit"):
        item = create_item(client, editor, title="draft page")
        seed.update({"draft_item_id": item["id"], "draft_version_id": item["version_id"]})
        return seed
    if profile == "media":
        item = create_item(client, editor, title="media page")
        seed["media_item_id"] = item["id"]
        return seed
    if profile == "approve":
        item = create_item(client, editor, title="pending page")
        seed["pending_version_id"] = submit_version(client, editor, item["id"])["version_id"]
        return seed
    if profile == "reject":
        item = create_item(client, editor, title="reject page")
        seed["reject_version_id"] = submit_version(client, editor, item["id"])["version_id"]
        return seed
    if profile == "publish":
        item = create_item(client, editor, title="publish page")
        version_id = submit_version(client, editor, item["id"])["version_id"]
        approve_version(client, admin, version_id)
        seed["publish_version_id"] = version_id
        return seed
    if profile == "rollback":
        item = create_item(client, editor, title="rollback page")
        first_version = submit_version(client, editor, item["id"])["version_id"]
        approve_version(client, admin, first_version)
        publish_version(client, admin, first_version)
        patched = client.patch(
            "/api/site/content-items/" + item["id"],
            headers=editor,
            json={"body": "second revision"},
        )
        assert patched.status_code == 200, patched.text
        second_version = submit_version(client, editor, item["id"])["version_id"]
        approve_version(client, admin, second_version)
        publish_version(client, admin, second_version)
        seed.update({
            "rollback_item_id": item["id"],
            "rollback_version_id": first_version,
            "second_version_id": second_version,
        })
        return seed
    if profile == "slot":
        seed["slot_id"] = insert_slot(engine)
        return seed
    if profile == "job":
        seed["job_id"] = insert_lead_job(engine)
        return seed
    if profile == "application":
        seed["application_id"] = insert_application(engine)
        return seed

    draft_item = create_item(client, editor, title="draft page")
    media_item = create_item(client, editor, title="media page")
    pending_item = create_item(client, editor, title="pending page")
    pending_version = submit_version(client, editor, pending_item["id"])["version_id"]
    reject_item = create_item(client, editor, title="reject page")
    reject_version = submit_version(client, editor, reject_item["id"])["version_id"]
    publish_item = create_item(client, editor, title="publish page")
    publish_version_id = submit_version(client, editor, publish_item["id"])["version_id"]
    approve_version(client, admin, publish_version_id)
    rollback_item = create_item(client, editor, title="rollback page")
    first_version = submit_version(client, editor, rollback_item["id"])["version_id"]
    approve_version(client, admin, first_version)
    publish_version(client, admin, first_version)
    patched = client.patch(
        "/api/site/content-items/" + rollback_item["id"],
        headers=editor,
        json={"body": "second revision"},
    )
    assert patched.status_code == 200, patched.text
    second_version = submit_version(client, editor, rollback_item["id"])["version_id"]
    approve_version(client, admin, second_version)
    publish_version(client, admin, second_version)
    seed.update({
        "draft_item_id": draft_item["id"],
        "draft_version_id": draft_item["version_id"],
        "media_item_id": media_item["id"],
        "pending_version_id": pending_version,
        "reject_version_id": reject_version,
        "publish_version_id": publish_version_id,
        "rollback_item_id": rollback_item["id"],
        "rollback_version_id": first_version,
        "second_version_id": second_version,
        "slot_id": insert_slot(engine),
        "job_id": insert_lead_job(engine),
        "application_id": insert_application(engine),
    })
    return seed