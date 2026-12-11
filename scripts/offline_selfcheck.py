"""Offline self-check: no database and no network required."""

from __future__ import annotations

import asyncio
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import HTTPException

from app.audit import audit_count_ok, ip_digest, payload_hash, record_audit
from app.iam import Principal, TokenError, decode_token, issue_token
from app.permissions import ALL_ACTIONS, Actions, ROLE_PERMISSIONS, require_site_permission
from app.routers.content import _enforce_self_review, self_review_allowed

ROOT = Path(__file__).resolve().parents[1]


class FakeSession:
    def __init__(self):
        self.rows = []

    def add(self, row):
        self.rows.append(row)

    def flush(self):
        return None

    def rollback(self):
        return None

    def commit(self):
        return None


def _request():
    settings = SimpleNamespace(audit_ip_salt="offline-salt", allow_self_review=False)
    return SimpleNamespace(
        scope={"state": {}},
        method="POST",
        path_params={},
        client=None,
        app=SimpleNamespace(state=SimpleNamespace(settings=settings)),
    )


def _principal(roles=("site_editor",)):
    return Principal(user_id="user-a", org_id="org-demo", site_id="site-demo", roles=frozenset(roles))


def _deny(action, roles):
    session = FakeSession()
    request = _request()
    dependency = require_site_permission(action)
    try:
        asyncio.run(dependency(request, principal=_principal(roles), session=session))
    except HTTPException as exc:
        return exc, session
    raise AssertionError("expected a 403")


def check_roles() -> bool:
    return (
        len(ALL_ACTIONS) == 12
        and ROLE_PERMISSIONS["site_admin"] == frozenset(ALL_ACTIONS)
        and len(ROLE_PERMISSIONS["site_editor"]) == 4
        and len(ROLE_PERMISSIONS["site_reviewer"]) == 4
    )


def check_ac1() -> bool:
    error, session = _deny(Actions.CONTENT_APPROVE, ("site_editor",))
    return (
        error.status_code == 403
        and error.detail["code"] == "permission_denied"
        and len(session.rows) == 1
        and session.rows[0].result == "denied"
        and session.rows[0].actor_id == "user-a"
    )


def check_ac2() -> bool:
    version = SimpleNamespace(id=uuid.uuid4(), submitted_by="user-a")
    session = FakeSession()
    request = _request()
    try:
        _enforce_self_review(
            request.app.state.settings,
            version,
            "user-a",
            request=request,
            session=session,
            principal=_principal(),
            action=Actions.CONTENT_APPROVE,
        )
        return False
    except HTTPException as exc:
        denied = exc.status_code == 403 and exc.detail["code"] == "self_review_forbidden"
        marked = len(session.rows) == 1 and session.rows[0].self_review is True
        allowed = self_review_allowed(allow_self_review=True, submitted_by="user-a", actor_id="user-a")
        return denied and marked and allowed


def check_ac3() -> bool:
    session = FakeSession()
    request = _request()
    record_audit(session, request, _principal(), action="probe", target_type="probe", target_id="1")
    one = audit_count_ok(len(session.rows)) and request.scope["state"]["audit_writes"] == 1
    record_audit(session, request, _principal(), action="probe", target_type="probe", target_id="1")
    two = not audit_count_ok(len(session.rows)) and request.scope["state"]["audit_writes"] == 2
    hashes = payload_hash({"a": 1}) and len(payload_hash({"a": 1})) == 64 and len(ip_digest("host", "salt")) == 64
    return bool(one and two and hashes)


def check_ac4_static() -> bool:
    source = (ROOT / "ops" / "grant_app_role.py").read_text(encoding="utf-8")
    required = [
        "REVOKE ALL ON TABLE",
        "GRANT INSERT ON TABLE",
        "REVOKE SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER",
        "REVOKE USAGE, CREATE ON SCHEMA public",
    ]
    forbidden = ["GRANT INSERT, SELECT", "GRANT SELECT ON TABLE"]
    return all(token in source for token in required) and not any(token in source for token in forbidden)


def check_iam() -> bool:
    secret = uuid.uuid4().hex
    token = issue_token(
        {"role": "site_admin", "sub": "u", "org_id": "o", "site_id": "s", "roles": ["site_admin"]}, secret
    )
    body, signature = token.rsplit(".", 1)
    return (
        len(signature) == 64
        and decode_token(token, secret)["roles"] == ["site_admin"]
        and _tamper_fails(body, signature, secret)
    )


def _tamper_fails(body, signature, secret) -> bool:
    flipped = ("0" if signature[0] != "0" else "1") + signature[1:]
    try:
        decode_token(body + "." + flipped, secret)
    except TokenError:
        return True
    return False


CHECKS = [
    ("AC1 permission denial", check_ac1),
    ("AC2 self-review denial", check_ac2),
    ("AC3 one-row invariant", check_ac3),
    ("AC4 static privilege SQL", check_ac4_static),
    ("role matrix", check_roles),
    ("IAM full HMAC", check_iam),
]


def run_checks() -> list[tuple[str, bool]]:
    return [(name, bool(check())) for name, check in CHECKS]


def main() -> int:
    results = run_checks()
    for name, passed in results:
        print("[offline-selfcheck] " + name + " " + ("PASS" if passed else "FAIL"))
    passed = sum(1 for _, ok in results if ok)
    print("[offline-selfcheck] passed=" + str(passed) + "/" + str(len(results)))
    print("OFFLINE_SELFCHECK_EXIT=" + ("0" if passed == len(results) else "1"))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())