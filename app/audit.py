"""Audit recording for two ledgers, with a file fallback and replay.

write_audit rows (ledger='write') are successful business writes: exactly one
per write, counted by the AC3 invariant. deny_audit rows (ledger='deny') are
refusals (403/404/409) with action='DENY' and a reason_code; they never count as
writes and never satisfy the write invariant.

When the database audit sink is unavailable the refusal is still decided (403),
and the deny record is appended to an append-only JSONL fallback channel. A
replay job (on startup and periodically) inserts those records later; the
unique event_id makes replay idempotent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import HTTPException, Request
from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.iam import Principal
from app.models import SiteAuditLog
from app.secure_file import open_private_append, write_private


logger = logging.getLogger(__name__)

# Best-effort audit writes must never rewrite an authorization response. This
# counter is exported for log scraping and is asserted by the 403 tests.
AUDIT_WRITE_FAILURES = {"total": 0}

LEDGER_WRITE = "write"
LEDGER_DENY = "deny"
DENY_ACTION = "DENY"

_FALLBACK_LOCK = threading.Lock()


def audit_count_ok(count: int) -> bool:
    """The commit guard accepts exactly one *write* audit row per write request."""
    return count == 1


def _state_get(request: Request, key: str, default=0):
    state = request.scope.setdefault("state", {})
    if isinstance(state, dict):
        return state.get(key, default)
    return getattr(state, key, default)


def _state_set(request: Request, key: str, value) -> None:
    state = request.scope.setdefault("state", {})
    if isinstance(state, dict):
        state[key] = value
    else:
        setattr(state, key, value)


def audit_writes(request: Request) -> int:
    """Number of *successful-write* audit rows in this request (AC3 ledger)."""
    return int(_state_get(request, "audit_writes", 0))


def audit_denies(request: Request) -> int:
    return int(_state_get(request, "audit_denies", 0))


def audit_rows_written(request: Request) -> int:
    return int(_state_get(request, "audit_rows", 0))


def require_audit_invariant(request: Request, count: int | None = None) -> None:
    actual = audit_writes(request) if count is None else count
    if not audit_count_ok(actual):
        raise HTTPException(
            status_code=500,
            detail={"code": "audit_invariant_violation", "audit_writes": actual},
        )


def note_audit_write_failure(request: Request, exc: BaseException) -> None:
    """Degrade traceability only: the decision stands, the row is in the fallback."""
    AUDIT_WRITE_FAILURES["total"] += 1
    _state_set(request, "audit_write_failed", True)
    logger.warning("audit write failed: %s: %s", type(exc).__name__, exc)


def commit_with_audit_check(session: Session, request: Request) -> None:
    """Check the invariant before commit; a violation rolls back via get_session."""
    require_audit_invariant(request)
    session.commit()


def _fallback_path(settings) -> Path:
    raw = getattr(settings, "audit_fallback_path", "") or "audit_fallback.jsonl"
    return Path(raw)


def fallback_record(values: dict, exc: BaseException) -> dict:
    """The JSONL record: hashes only, never a body, token or contact field."""
    record = dict(values)
    created_at = record.get("created_at")
    if isinstance(created_at, datetime):
        record["created_at"] = created_at.isoformat()
    record["fallback_reason"] = type(exc).__name__
    record["fallback_recorded_at"] = datetime.utcnow().isoformat() + "Z"
    return record


def append_fallback(settings, values: dict, exc: BaseException) -> None:
    """Append one deny record to the local fallback channel (best effort)."""
    path = _fallback_path(settings)
    record = fallback_record(values, exc)
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        with _FALLBACK_LOCK:
            # Owner-only on creation (0600) and re-tightened on every open: the
            # records carry actor ids and denial reasons, not public data.
            with open_private_append(path) as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
    except Exception as fallback_error:  # pragma: no cover - disk failure is terminal
        logger.error("audit fallback channel unavailable: %s: %s", type(fallback_error).__name__, fallback_error)


def append_pending_fallback(settings, session: Session, exc: BaseException) -> None:
    """Copy any pending audit rows to the fallback file before a failed rollback."""
    for obj in list(getattr(session, "new", ())):
        if not isinstance(obj, SiteAuditLog):
            continue
        values = {column.name: getattr(obj, column.name) for column in obj.__table__.columns if column.name != "id"}
        append_fallback(settings, values, exc)


def replay_audit_fallback(session: Session, settings) -> int:
    """Insert fallback records into site_audit_log; event_id makes it idempotent.

    A plain INSERT is used on purpose: PostgreSQL evaluates ON CONFLICT arbiter
    inference with SELECT privilege, which the append-only app role does not
    hold. A unique violation on event_id means the record was already replayed,
    so it is skipped inside a savepoint and the run continues.
    """
    path = _fallback_path(settings)
    if not path.exists():
        return 0
    with _FALLBACK_LOCK:
        lines = path.read_text(encoding="utf-8").splitlines()
        remaining: list[str] = []
        inserted = 0
        for line in lines:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                remaining.append(line)
                continue
            record.pop("fallback_reason", None)
            record.pop("fallback_recorded_at", None)
            created_at = record.get("created_at")
            if isinstance(created_at, str):
                try:
                    record["created_at"] = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                except ValueError:
                    record.pop("created_at", None)
            allowed = {
                "event_id",
                "ledger",
                "org_id",
                "site_id",
                "actor_id",
                "action",
                "target_type",
                "target_id",
                "before_hash",
                "after_hash",
                "ip_hash",
                "result",
                "reason_code",
                "self_review",
                "created_at",
            }
            payload = {key: value for key, value in record.items() if key in allowed}
            if not payload.get("event_id"):
                continue
            try:
                with session.begin_nested():
                    session.execute(insert(SiteAuditLog).values(**payload))
                inserted += 1
            except IntegrityError:
                # event_id is already in the ledger: replay is idempotent.
                continue
        session.commit()
        if remaining:
            write_private(path, "\n".join(remaining) + "\n")
        else:
            path.unlink(missing_ok=True)
        return inserted


# Audit payloads are projections, not copies of the business row. Only these
# non-sensitive scalar fields may enter a before/after digest; free text bodies
# are represented by their sha256 plus their character length, so the audit
# trail never stores or hashes article bodies, contact details or other PII.
AUDIT_PAYLOAD_FIELDS = frozenset(
    {
        "slug",
        "title",
        "version_no",
        "version_status",
        "status",
        "attempts",
        "deleted",
        "submitted_by",
        "reviewed_by",
        "self_review",
        "current_version_id",
        "name",
        "capacity",
        "active",
        "start_at",
        "end_at",
        "body_sha256",
        "body_len",
        "content_hash",
        "content_len",
    }
)

# A raw body field is never hashed: it is replaced by digest + length.
BODY_FIELDS = ("body", "body_md", "content")


def audit_payload(payload: dict | None) -> dict | None:
    """Project an audit payload onto the non-sensitive whitelist.

    The digest covers this canonical projection only: whitelisted scalar fields
    plus, for free-text bodies, `body_sha256` and `body_len`. Body text,
    e-mail addresses, phone numbers and other personal data never enter the
    projection (unknown keys are dropped, i.e. the projection fails closed).
    """
    if payload is None:
        return None
    projected: dict = {}
    for key, value in payload.items():
        if key in AUDIT_PAYLOAD_FIELDS:
            projected[key] = value
        elif key in BODY_FIELDS and isinstance(value, str):
            projected["body_sha256"] = sha256_text(value)
            projected["body_len"] = len(value)
    return projected


def payload_hash(payload: dict | None) -> str | None:
    """sha256 of the canonical JSON of a whitelisted audit payload."""
    projection = audit_payload(payload)
    if projection is None:
        return None
    canonical = json.dumps(projection, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ip_digest(client_host: str | None, salt: str) -> str:
    """HMAC-SHA256(SITE_IP_HASH_KEY, client_ip) as hex; the raw address is never stored."""
    if not salt:
        raise ValueError("SITE_IP_HASH_KEY must not be empty")
    return hmac.new(salt.encode("utf-8"), (client_host or "unknown").encode("utf-8"), hashlib.sha256).hexdigest()


def record_audit(
    session: Session,
    request: Request,
    principal: Principal,
    *,
    action: str,
    target_type: str,
    target_id: str,
    before: dict | None = None,
    after: dict | None = None,
    self_review: bool = False,
    result: str = "ok",
    reason_code: str | None = None,
) -> SiteAuditLog:
    settings = request.app.state.settings
    client_host = request.client.host if request.client else None
    ledger = LEDGER_WRITE if result == "ok" else LEDGER_DENY
    stored_action = action if ledger == LEDGER_WRITE else DENY_ACTION
    stored_reason = reason_code
    if ledger == LEDGER_DENY and stored_reason is None:
        stored_reason = "forbidden" if result == "denied" else "not_found"
    values = {
        "event_id": uuid.uuid4().hex,
        "ledger": ledger,
        "org_id": principal.org_id,
        "site_id": principal.site_id,
        "actor_id": principal.user_id,
        "action": stored_action,
        "target_type": target_type,
        "target_id": str(target_id),
        # before_hash/after_hash are digests of the whitelisted projection built by
        # audit_payload(): a free-text body contributes its sha256 plus its length,
        # never the text itself, and contact details are dropped before hashing.
        "before_hash": payload_hash(before),
        "after_hash": payload_hash(after),
        "ip_hash": ip_digest(client_host, settings.audit_ip_salt),
        "result": result,
        "reason_code": stored_reason,
        "self_review": self_review,
    }
    row = SiteAuditLog(**values)
    session.add(row)
    try:
        session.flush()
    except Exception as exc:
        # The refusal must still leave a trace: append to the fallback channel
        # and let the caller keep the authorization verdict; replay restores it.
        append_fallback(settings, values, exc)
        raise
    _state_set(request, "audit_rows", audit_rows_written(request) + 1)
    if ledger == LEDGER_WRITE:
        _state_set(request, "audit_writes", audit_writes(request) + 1)
    else:
        _state_set(request, "audit_denies", audit_denies(request) + 1)
    return row
