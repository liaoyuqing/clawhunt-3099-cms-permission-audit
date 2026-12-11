"""Audit digests cover a whitelist, so bodies and contact details never enter."""

from __future__ import annotations

import json
import re

from sqlalchemy import text

from app.audit import audit_payload, payload_hash
from tests.support import auth, unique_slug

MARKER = "AUDIT-BODY-MARKER-7f31"
EMAIL = "owner@example.org"
PHONE = "13800001234"


def test_projection_replaces_body_with_digest_and_length():
    body = MARKER + " contact " + EMAIL + " " + PHONE
    projected = audit_payload({"title": "t", "body": body, "email": EMAIL, "phone": PHONE})
    assert "body" not in projected
    assert "email" not in projected and "phone" not in projected
    assert projected["body_len"] == len(body)
    assert re.fullmatch(r"[0-9a-f]{64}", projected["body_sha256"])
    blob = json.dumps(projected, sort_keys=True)
    for secret in (MARKER, EMAIL, PHONE):
        assert secret not in blob


def test_payload_hash_is_stable_across_key_order():
    assert payload_hash({"title": "t", "body": "b"}) == payload_hash({"body": "b", "title": "t"})


def test_audit_rows_hold_no_body_or_contact_literal(client, engine):
    editor = auth(["site_editor"], "editor-1")
    body = MARKER + " contact " + EMAIL + " " + PHONE
    created = client.post(
        "/api/site/content-items",
        headers=editor,
        json={"slug": unique_slug("privacy"), "title": "Privacy", "body": body},
    )
    assert created.status_code == 201, created.text
    updated = client.patch(
        "/api/site/content-items/" + created.json()["id"],
        headers=editor,
        json={"title": "renamed"},
    )
    assert updated.status_code == 200, updated.text

    with engine.connect() as conn:
        blob = conn.execute(
            text("SELECT coalesce(string_agg(entry::text, ' '), '') FROM site_audit_log AS entry")
        ).scalar_one()
        hashes = conn.execute(text("SELECT before_hash, after_hash FROM site_audit_log")).all()
    assert blob
    for secret in (MARKER, EMAIL, PHONE):
        assert secret not in blob
    for before, after in hashes:
        for value in (before, after):
            assert value is None or re.fullmatch(r"[0-9a-f]{64}", value)
