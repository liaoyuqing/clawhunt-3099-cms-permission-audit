"""The audit digest and the stub token are salted HMAC-SHA256, checked offline."""

from __future__ import annotations

import re
import time
import uuid

import pytest

from app.audit import ip_digest
from app.iam import TokenError, decode_token, issue_token, role_key

HOST = "docs-host.example"
OTHER_HOST = "docs-host-2.example"


def _salt() -> str:
    return uuid.uuid4().hex


def test_ip_digest_is_stable_for_the_same_address_and_salt():
    salt = _salt()
    first = ip_digest(HOST, salt)
    second = ip_digest(HOST, salt)
    assert first == second
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert HOST not in first


def test_ip_digest_changes_when_the_salt_changes():
    assert ip_digest(HOST, _salt()) != ip_digest(HOST, _salt())


def test_ip_digest_changes_when_the_address_changes():
    salt = _salt()
    assert ip_digest(HOST, salt) != ip_digest(OTHER_HOST, salt)


def test_stub_token_rejects_a_token_signed_with_another_secret():
    claims = {
        "sub": "admin-1",
        "org_id": "org-demo",
        "site_id": "site-demo",
        "role": "site_admin",
        "roles": ["site_admin"],
        "exp": int(time.time()) + 600,
    }
    signing_key, other_key = _salt(), _salt()
    token = issue_token(claims, signing_key)
    assert decode_token(token, signing_key)["sub"] == "admin-1"
    with pytest.raises(TokenError) as raised:
        decode_token(token, other_key)
    assert "bad signature" in str(raised.value)


def test_stub_token_signature_covers_the_role_claim():
    claims = {
        "sub": "editor-1",
        "org_id": "org-demo",
        "site_id": "site-demo",
        "role": "site_editor",
        "roles": ["site_editor"],
        "exp": int(time.time()) + 600,
    }
    signing_key = _salt()
    _, signature = issue_token(claims, signing_key).rsplit(".", 1)
    forged_claims = dict(claims, role="site_admin", roles=["site_admin"])
    forged_body = issue_token(forged_claims, signing_key).rsplit(".", 1)[0]
    forged = forged_body + "." + signature
    with pytest.raises(TokenError):
        decode_token(forged, signing_key)


def test_role_derived_keys_differ_and_a_rewritten_role_fails_verification():
    root = _salt()
    assert role_key(root, "site_editor") != role_key(root, "site_admin")
    claims = {
        "role": "site_editor",
        "sub": "editor-1",
        "org_id": "org-demo",
        "site_id": "site-demo",
        "roles": ["site_editor"],
        "exp": int(time.time()) + 600,
    }
    token = issue_token(claims, root)
    assert decode_token(token, root)["role"] == "site_editor"
    forged_claims = dict(claims, role="site_admin")
    forged_body = issue_token(forged_claims, root).rsplit(".", 1)[0]
    forged = forged_body + "." + token.rsplit(".", 1)[1]
    with pytest.raises(TokenError) as raised:
        decode_token(forged, root)
    assert "bad signature" in str(raised.value)
