"""Caps are configuration, and the body cap is enforced before the app runs.

These checks need no database: they prove the configured limits and the ASGI
guard on their own, which is what the offline suite runs on any machine.
"""

from __future__ import annotations

import asyncio

import pytest

from app.config import ConfigError, Settings, load_settings
from app.limits import BodySizeLimitMiddleware

LIMIT = 2048

def _settings(**overrides) -> Settings:
    base = dict(
        database_url="postgresql+psycopg://app:secret@db.example:5432/site",
        audit_ip_salt="salt",
        iam_stub_secret="secret",
        environment="test",
    )
    base.update(overrides)
    return Settings(**base)


def test_body_cap_must_cover_the_upload_cap():
    _settings(max_upload_bytes=4096, max_body_bytes=4096).validate()
    with pytest.raises(ConfigError):
        _settings(max_upload_bytes=4096, max_body_bytes=1024).validate()


def test_upload_cap_must_be_positive():
    with pytest.raises(ConfigError):
        _settings(max_upload_bytes=0, max_body_bytes=1024).validate()


def test_caps_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("SITE_DB_URL", "postgresql+psycopg://app:secret@db.example:5432/site")
    monkeypatch.setenv("SITE_IP_HASH_KEY", "salt")
    monkeypatch.setenv("IAM_STUB_SECRET", "secret")
    monkeypatch.setenv("SITE_MAX_UPLOAD_BYTES", "1024")
    monkeypatch.setenv("SITE_MAX_BODY_BYTES", "4096")
    settings = load_settings()
    assert settings.max_upload_bytes == 1024
    assert settings.max_body_bytes == 4096


def _scope(headers: list[tuple[bytes, bytes]] | None = None) -> dict:
    return {"type": "http", "method": "POST", "path": "/api/site/content-items", "headers": headers or []}


def _receiver(chunks: list[bytes]):
    pending = list(chunks)

    async def receive():
        if pending:
            return {"type": "http.request", "body": pending.pop(0), "more_body": True}
        return {"type": "http.request", "body": b"", "more_body": False}

    return receive


def _drive(app, scope, chunks):
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, _receiver(chunks), send))
    return sent


def _recording_app(state: dict):
    async def app(scope, receive, send):
        state["reached"] = True
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        state["body"] = body
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return app


def _status(sent: list[dict]) -> int:
    return next(message["status"] for message in sent if message["type"] == "http.response.start")


def test_declared_oversized_body_never_reaches_the_app():
    state: dict = {}
    middleware = BodySizeLimitMiddleware(_recording_app(state), LIMIT)
    sent = _drive(middleware, _scope([(b"content-length", b"99999999")]), [b"{}"])
    assert _status(sent) == 413
    assert state == {}


def test_undeclared_oversized_stream_never_reaches_the_app():
    state: dict = {}
    middleware = BodySizeLimitMiddleware(_recording_app(state), LIMIT)
    sent = _drive(middleware, _scope(), [b"x" * 1024] * 4)
    assert _status(sent) == 413
    assert state == {}


def test_body_at_the_cap_is_replayed_unchanged():
    state: dict = {}
    payload = b"y" * LIMIT
    middleware = BodySizeLimitMiddleware(_recording_app(state), LIMIT)
    sent = _drive(middleware, _scope(), [payload[:1000], payload[1000:]])
    assert _status(sent) == 200
    assert state["body"] == payload
