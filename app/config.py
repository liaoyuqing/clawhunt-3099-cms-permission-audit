"""Settings are read from environment variables only; no secrets live in code."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}
_SCHEMA = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or unsafe."""


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(name + " must be a boolean flag")


@dataclass(frozen=True)
class Settings:
    database_url: str
    audit_ip_salt: str
    iam_stub_secret: str
    db_schema: str = "public"
    allow_self_review: bool = False
    iam_stub_enabled: bool = True
    environment: str = "development"
    media_root: str = "var/media"
    max_upload_bytes: int = 5 * 1024 * 1024
    # Hard cap on any request body, applied at the ASGI boundary before parsing,
    # so an oversized upload is rejected before it can be buffered, validated or
    # hashed. It must be at least max_upload_bytes or no upload could ever pass.
    max_body_bytes: int = 8 * 1024 * 1024
    app_role: str | None = None
    allow_owner_login: bool = False
    audit_fallback_path: str = "audit_fallback.jsonl"
    audit_replay_seconds: int = 60

    def validate(self) -> "Settings":
        if not self.database_url:
            raise ConfigError("SITE_DB_URL is required")
        if not self.audit_ip_salt:
            raise ConfigError("SITE_IP_HASH_KEY (legacy alias AUDIT_IP_SALT) is required")
        if not self.iam_stub_secret:
            raise ConfigError("IAM_STUB_SECRET is required")
        if not _SCHEMA.match(self.db_schema):
            raise ConfigError("SITE_DB_SCHEMA must be a plain SQL identifier")
        if self.iam_stub_enabled and self.environment == "production":
            raise ConfigError("the IAM stub must be disabled in production")
        if self.environment == "production" and not self.app_role:
            raise ConfigError("SITE_APP_ROLE is required in production")
        if self.audit_replay_seconds < 1:
            raise ConfigError("SITE_AUDIT_REPLAY_SECONDS must be a positive integer")
        if self.max_upload_bytes < 1:
            raise ConfigError("SITE_MAX_UPLOAD_BYTES must be a positive integer")
        if self.max_body_bytes < self.max_upload_bytes:
            raise ConfigError("SITE_MAX_BODY_BYTES must be >= SITE_MAX_UPLOAD_BYTES, otherwise no upload can be sent")
        return self


def load_settings() -> Settings:
    settings = Settings(
        database_url=os.environ.get("SITE_DB_URL", ""),
        # The HMAC key never enters the repo, the database, logs or the response:
        # it is read once from the environment, with the old name still accepted.
        audit_ip_salt=os.environ.get("SITE_IP_HASH_KEY") or os.environ.get("AUDIT_IP_SALT", ""),
        iam_stub_secret=os.environ.get("IAM_STUB_SECRET", ""),
        db_schema=os.environ.get("SITE_DB_SCHEMA", "public").strip() or "public",
        allow_self_review=_flag("SITE_ALLOW_SELF_REVIEW", False),
        iam_stub_enabled=_flag("IAM_STUB_ENABLED", True),
        environment=os.environ.get("SITE_ENV", "development").strip().lower(),
        media_root=os.environ.get("SITE_MEDIA_ROOT", "var/media"),
        max_upload_bytes=int(os.environ.get("SITE_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))),
        max_body_bytes=int(os.environ.get("SITE_MAX_BODY_BYTES", str(8 * 1024 * 1024))),
        app_role=os.environ.get("SITE_APP_ROLE") or None,
        allow_owner_login=_flag("SITE_ALLOW_OWNER_LOGIN", False),
        audit_fallback_path=os.environ.get("SITE_AUDIT_FALLBACK_PATH", "audit_fallback.jsonl"),
        audit_replay_seconds=int(os.environ.get("SITE_AUDIT_REPLAY_SECONDS", "60")),
    )
    return settings.validate()
