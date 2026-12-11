"""The audit trail stores an HMAC digest, never the raw client address."""

from __future__ import annotations

import re

from sqlalchemy import text

from tests.support import auth, unique_slug

RAW_ADDRESS_MARKERS = ("127.0.0.1", "::1", "testclient")


def test_stored_digest_is_a_digest_and_no_raw_address_reaches_the_table(client, engine):
    response = client.post(
        "/api/site/content-items",
        json={"slug": unique_slug("item"), "title": "Privacy", "body": "Audit trail privacy probe."},
        headers=auth(["site_editor"], "editor-1"),
    )
    assert response.status_code == 201

    with engine.connect() as conn:
        digests = [row[0] for row in conn.execute(text("SELECT ip_hash FROM site_audit_log"))]
        blob = conn.execute(
            text("SELECT coalesce(string_agg(entry::text, ' '), '') FROM site_audit_log AS entry")
        ).scalar_one()

    assert digests, "the write endpoint must have appended an audit row"
    for digest in digests:
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        assert digest not in RAW_ADDRESS_MARKERS
    for marker in RAW_ADDRESS_MARKERS:
        assert marker not in blob
