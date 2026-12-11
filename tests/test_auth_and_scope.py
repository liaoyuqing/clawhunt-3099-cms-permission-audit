"""Token checks and site scoping around the permission dependency."""

from __future__ import annotations

import base64
import json
import time

from app.iam import issue_token
from tests.seed import build_seed
from tests.support import ADMIN_ID, ORG_ID, SITE_ID, TEST_SECRET, auth

BODY = {"slug": "auth-probe", "title": "probe", "body": "x"}


def test_missing_token_is_401(client):
    response = client.post("/api/site/content-items", json=BODY)
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "missing_token"


def test_tampered_token_is_401(client):
    token = auth(["site_admin"], ADMIN_ID)["X-IAM-Token"]
    body, signature = token.rsplit(".", 1)
    assert len(signature) == 64
    flipped = ("0" if signature[0] != "0" else "1") + signature[1:]
    response = client.post("/api/site/content-items", json=BODY, headers={"X-IAM-Token": body + "." + flipped})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_token"


def test_role_claim_requires_valid_signature(client):
    token = auth(["site_editor"], ADMIN_ID)["X-IAM-Token"]
    body, signature = token.rsplit(".", 1)
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["roles"] = ["site_admin"]
    forged_body = (
        base64.urlsafe_b64encode(
            json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        .decode("ascii")
        .rstrip("=")
    )
    response = client.post(
        "/api/site/content-items", json=BODY, headers={"X-IAM-Token": forged_body + "." + signature}
    )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_token"


def test_expired_token_is_401(client):
    claims = {
        "sub": ADMIN_ID,
        "org_id": ORG_ID,
        "site_id": SITE_ID,
        "roles": ["site_admin"],
        "exp": int(time.time()) - 60,
    }
    response = client.post(
        "/api/site/content-items", json=BODY, headers={"X-IAM-Token": issue_token(claims, TEST_SECRET)}
    )
    assert response.status_code == 401


def test_other_site_cannot_touch_item(client, engine):
    seed = build_seed(client, engine)
    other_site = auth(["site_admin"], ADMIN_ID, site_id="site-other")

    response = client.patch(
        "/api/site/content-items/" + seed["draft_item_id"],
        headers=other_site,
        json={"title": "cross site"},
    )

    assert response.status_code == 404