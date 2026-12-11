"""The IP-hash key is environment-only and startup fails without it."""

from __future__ import annotations

import pytest

from app.audit import ip_digest
from app.config import ConfigError, load_settings


def _load(monkeypatch, hash_key: str, legacy: str):
    monkeypatch.setenv("SITE_DB_URL", "postgresql+psycopg://site_app@localhost/site")
    monkeypatch.setenv("IAM_STUB_SECRET", "test-secret")
    monkeypatch.setenv("SITE_IP_HASH_KEY", hash_key)
    monkeypatch.setenv("AUDIT_IP_SALT", legacy)
    return load_settings()


def test_missing_key_fails_startup(monkeypatch):
    with pytest.raises(ConfigError) as caught:
        _load(monkeypatch, "", "")
    assert "SITE_IP_HASH_KEY" in str(caught.value)


def test_key_comes_from_the_environment_with_the_legacy_alias(monkeypatch):
    current = _load(monkeypatch, "first-key", "")
    legacy = _load(monkeypatch, "", "legacy-key")
    assert current.audit_ip_salt == "first-key"
    assert legacy.audit_ip_salt == "legacy-key"
    assert ip_digest("203.0.113.9", current.audit_ip_salt) != ip_digest("203.0.113.9", legacy.audit_ip_salt)
    with pytest.raises(ValueError):
        ip_digest("203.0.113.9", "")
