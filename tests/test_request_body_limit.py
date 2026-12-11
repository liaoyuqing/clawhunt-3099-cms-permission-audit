"""Safety: an oversized request body is refused before it can be buffered."""

from __future__ import annotations

from tests.seed import build_seed
from tests.support import PNG_BYTES, audit_total_count, unique_slug

LIMIT = 2048


def test_oversized_json_body_is_rejected_with_413_and_no_audit_row(build_client, engine):
    client = build_client(max_body_bytes=LIMIT, max_upload_bytes=1024)
    before = audit_total_count(engine)
    response = client.post(
        "/api/site/content-items",
        json={"slug": unique_slug("big"), "title": "t" * (LIMIT * 3), "body": "x"},
    )
    assert response.status_code == 413, response.text
    detail = response.json()["detail"]
    assert detail == {"code": "request_body_too_large", "limit_bytes": LIMIT}
    assert audit_total_count(engine) == before


def test_chunked_oversized_body_is_rejected_with_413_and_no_audit_row(build_client, engine):
    client = build_client(max_body_bytes=LIMIT, max_upload_bytes=1024)
    before = audit_total_count(engine)
    payload = b"z" * (LIMIT * 3)
    response = client.post(
        "/api/site/content-items",
        content=iter([payload[i : i + 512] for i in range(0, len(payload), 512)]),
    )
    assert response.status_code == 413, response.text
    assert response.json()["detail"]["code"] == "request_body_too_large"
    assert audit_total_count(engine) == before


def test_body_within_the_cap_still_reaches_the_write_endpoint(client, engine):
    seed = build_seed(client, engine, profile="none")
    before = audit_total_count(engine)
    response = client.post(
        "/api/site/content-items",
        headers=seed["editor"],
        json={"slug": unique_slug("cap-ok"), "title": "within cap", "body": "small body"},
    )
    assert response.status_code < 300, response.text
    assert audit_total_count(engine) == before + 1


def test_upload_over_the_file_cap_is_rejected_with_413_and_no_audit_row(build_client, engine):
    client = build_client(max_body_bytes=64 * 1024, max_upload_bytes=1024)
    seed = build_seed(client, engine, profile="media")
    before = audit_total_count(engine)
    oversized = PNG_BYTES + b"\x00" * 1024
    response = client.post(
        "/api/site/content-items/" + seed["media_item_id"] + "/media",
        headers=seed["editor"],
        files={"file": ("big.png", oversized, "image/png")},
    )
    assert response.status_code == 413, response.text
    assert response.json()["detail"] == {"code": "media_too_large", "limit_bytes": 1024}
    assert audit_total_count(engine) == before