"""S2-IAM interface stub.

The real platform verifies S2-IAM access tokens. Until that module is wired in,
this stub issues and verifies HMAC-signed tokens behind an explicit switch and
refuses to boot in production while enabled.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request


class TokenError(ValueError):
    pass


@dataclass(frozen=True)
class Principal:
    user_id: str
    org_id: str
    site_id: str
    roles: frozenset[str]


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _signing_message(claims: dict, body: str) -> str:
    """Canonical string the stub signs: sub|org_id|site_id|roles|exp plus the encoded body."""
    roles = ",".join(sorted(str(role) for role in claims.get("roles", [])))
    parts = [
        str(claims.get("sub", "")),
        str(claims.get("org_id", "")),
        str(claims.get("site_id", "")),
        roles,
        str(claims.get("exp", "")),
    ]
    return "|".join(parts) + "|" + body


def role_key(root_secret: str, role: str) -> str:
    """Derive one signing key per role: hmac(root_secret, role)."""
    return hmac.new(root_secret.encode("utf-8"), role.encode("utf-8"), hashlib.sha256).hexdigest()


def _sign(message: str, secret: str, role: str) -> str:
    return hmac.new(role_key(secret, role).encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def issue_token(claims: dict, secret: str) -> str:
    role = str(claims.get("role", ""))
    body = _b64encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return body + "." + _sign(_signing_message(claims, body), secret, role)


def decode_token(token: str, secret: str) -> dict:
    try:
        body, signature = token.rsplit(".", 1)
    except ValueError as exc:
        raise TokenError("malformed token") from exc
    try:
        claims = json.loads(_b64decode(body))
    except (ValueError, json.JSONDecodeError) as exc:
        raise TokenError("bad payload") from exc
    if not isinstance(claims, dict):
        raise TokenError("bad payload")
    expected = _sign(_signing_message(claims, body), secret, str(claims.get("role", "")))
    if not hmac.compare_digest(expected, signature):
        raise TokenError("bad signature")
    expiry = claims.get("exp")
    if expiry is not None and time.time() > float(expiry):
        raise TokenError("expired")
    role = claims.get("role")
    if not isinstance(role, str) or not role:
        raise TokenError("missing claim role")
    if role not in claims["roles"]:
        raise TokenError("role is not one of the claimed roles")
    for key in ("sub", "org_id", "site_id"):
        if key not in claims:
            raise TokenError("missing claim " + key)
    if not isinstance(claims["roles"], list) or not claims["roles"]:
        raise TokenError("empty roles")
    return claims

async def get_principal(request: Request) -> Principal:
    settings = request.app.state.settings
    if not settings.iam_stub_enabled:
        raise HTTPException(status_code=503, detail={"code": "iam_not_configured"})
    token = request.headers.get("X-IAM-Token")
    if not token:
        raise HTTPException(status_code=401, detail={"code": "missing_token"})
    try:
        claims = decode_token(token, settings.iam_stub_secret)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail={"code": "invalid_token", "reason": str(exc)}) from exc
    principal = Principal(
        user_id=str(claims["sub"]),
        org_id=str(claims["org_id"]),
        site_id=str(claims["site_id"]),
        roles=frozenset(str(role) for role in claims["roles"]),
    )
    request.state.principal = principal
    return principal
