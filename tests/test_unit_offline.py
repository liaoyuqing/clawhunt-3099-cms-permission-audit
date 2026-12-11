"""Pure-logic tests that need no database and no SITE_TEST_DB_URL."""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid

import pytest

from app.audit import audit_count_ok, ip_digest
from app.config import ConfigError, Settings, load_settings
from app.permissions import (
    ALL_ACTIONS,
    DENIAL_TARGET_TYPES,
    ROLE_PERMISSIONS,
    denial_detail,
    permissions_for,
)
from app.routers.content import self_review_allowed


def test_role_matrix_matches_the_action_contract():
    assert len(ALL_ACTIONS) == 12
    assert ROLE_PERMISSIONS["site_admin"] == frozenset(ALL_ACTIONS)
    assert ROLE_PERMISSIONS["site_editor"] == frozenset(
        {
            "content.draft.create",
            "content.draft.update",
            "content.media.upload",
            "content.submit",
        }
    )
    assert ROLE_PERMISSIONS["site_reviewer"] == frozenset(
        {
            "content.approve",
            "content.reject",
            "content.publish",
            "content.rollback",
        }
    )
    for role, granted in ROLE_PERMISSIONS.items():
        assert granted <= set(ALL_ACTIONS), role
    assert set(ROLE_PERMISSIONS) == {"site_editor", "site_reviewer", "site_admin"}
    assert set(DENIAL_TARGET_TYPES) == set(ALL_ACTIONS)


def test_permission_lookup_unions_stacked_roles():
    assert permissions_for({"site_editor"}) == ROLE_PERMISSIONS["site_editor"]
    stacked = permissions_for({"site_editor", "site_admin"})
    assert stacked == ROLE_PERMISSIONS["site_admin"]
    assert permissions_for(set()) == frozenset()


def test_denied_response_body_contract():
    detail = denial_detail("content.approve", {"site_admin", "site_editor"})

    assert detail == {
        "code": "permission_denied",
        "required_action": "content.approve",
        "roles": ["site_admin", "site_editor"],
    }


def test_self_review_decision_for_author_and_reviewer():
    assert self_review_allowed(allow_self_review=False, submitted_by="user-a", actor_id="user-a") is False
    assert self_review_allowed(allow_self_review=True, submitted_by="user-a", actor_id="user-a") is True
    assert self_review_allowed(allow_self_review=False, submitted_by="user-a", actor_id="user-b") is True
    assert self_review_allowed(allow_self_review=False, submitted_by=None, actor_id="user-b") is True


def test_ip_digest_is_salted_sha256_without_the_raw_address():
    first = ip_digest("client-host.example", "salt-one")
    again = ip_digest("client-host.example", "salt-one")
    other_salt = ip_digest("client-host.example", "salt-two")

    assert first == again
    assert first != other_salt
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert "client-host.example" not in first


def test_ip_digest_is_hmac_sha256_keyed_with_the_salt():
    assert ip_digest("docs-host.example", "salt-one") == hmac.new(
        b"salt-one", b"docs-host.example", hashlib.sha256
    ).hexdigest()
    assert ip_digest(None, "salt-one") == hmac.new(b"salt-one", b"unknown", hashlib.sha256).hexdigest()
    assert ip_digest("docs-host.example", "salt-one") != ip_digest("docs-host.example", "salt-two")


def test_ip_digest_requires_a_salt():
    with pytest.raises(ValueError):
        ip_digest("docs-host.example", "")


def test_audit_count_contract():
    assert audit_count_ok(1) is True
    assert audit_count_ok(0) is False
    assert audit_count_ok(2) is False
    assert audit_count_ok(-1) is False


def test_settings_validate_requires_both_secrets(monkeypatch):
    with pytest.raises(ConfigError):
        Settings(database_url="postgresql://db", audit_ip_salt="salt", iam_stub_secret="").validate()
    with pytest.raises(ConfigError):
        Settings(database_url="postgresql://db", audit_ip_salt="", iam_stub_secret=uuid.uuid4().hex).validate()


def test_load_settings_fails_fast_without_secret(monkeypatch):
    monkeypatch.setenv("SITE_DB_URL", "postgresql://db")
    monkeypatch.setenv("AUDIT_IP_SALT", "salt")
    monkeypatch.delenv("IAM_STUB_SECRET", raising=False)

    with pytest.raises(ConfigError) as error:
        load_settings()

    assert "IAM_STUB_SECRET" in str(error.value)
    assert "salt" not in str(error.value)
