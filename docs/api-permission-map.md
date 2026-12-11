# Write endpoint to permission and audit map

Every row below is asserted by `tests/test_ac3_audit_coverage.py` in both
directions. The append-only table holds two ledgers, distinguished by
`site_audit_log.ledger`:

- `write` — an authorised call appends exactly one row with `result='ok'`,
  the permission action and the business `target_type`. This is the ledger the
  AC3 invariant counts.
- `deny` — a call without the action appends exactly one row with
  `action='DENY'`, `result='denied'`, `reason_code='forbidden'`, the caller as
  `actor_id`, the business `target_type` and null `before_hash`/`after_hash`.
  Deny rows are never counted as writes.

The same file fails if a new `/api/site/` write route appears in the OpenAPI
document without a case here.

| Method | Path | Permission action | Audit action | Target type |
| --- | --- | --- | --- | --- |
| POST | `/api/site/content-items` | `content.draft.create` | `content.draft.create` | `content_item` |
| PATCH | `/api/site/content-items/{item_id}` | `content.draft.update` | `content.draft.update` | `content_item` |
| POST | `/api/site/content-items/{item_id}/media` | `content.media.upload` | `content.media.upload` | `media_asset` |
| POST | `/api/site/content-items/{item_id}/submit` | `content.submit` | `content.submit` | `content_version` |
| POST | `/api/site/content-versions/{version_id}/approve` | `content.approve` | `content.approve` | `content_version` |
| POST | `/api/site/content-versions/{version_id}/reject` | `content.reject` | `content.reject` | `content_version` |
| POST | `/api/site/content-versions/{version_id}/publish` | `content.publish` | `content.publish` | `content_version` |
| POST | `/api/site/content-items/{item_id}/rollback` | `content.rollback` | `content.rollback` | `content_item` |
| PUT | `/api/site/admin/visit-slots/{slot_id}` | `admin.visit_slot.update` | `admin.visit_slot.update` | `visit_slot` |
| POST | `/api/site/admin/lead-sync/{job_id}/retry` | `admin.lead_sync.retry` | `admin.lead_sync.retry` | `lead_sync_job` |
| POST | `/api/site/admin/applications/{application_id}/delete` | `admin.application.delete` | `admin.application.delete` | `membership_application` |
| POST | `/api/site/admin/privacy-policies` | `admin.privacy_policy.publish` | `admin.privacy_policy.publish` | `privacy_policy` |

## Audit reads

The application exposes no audit read route: the runtime role has `INSERT` only
on `site_audit_log` (`SELECT` is revoked), so it cannot read or export rows.
Auditors read the table with a separate DBA/owner connection;
`tests/test_audit_api.py` asserts the path is absent and the OpenAPI document
has no audit route.

## Audit row fields

`actor_id`, `action`, `target_type`, `target_id`, `before_hash`, `after_hash`,
`result`, `reason_code`, `self_review`, `created_at`. `ip_hash` is written by the application and
cannot be read back by that role.

A successful call appends one write-ledger row. A refusal appends one deny-ledger
row: 403 from `require_site_permission` or the self-review rule, and 404/409 from
the exception handlers. A call stopped earlier by request validation (422) enters
neither ledger; it appends one row to `site_request_reject` (`id`, `org_id`,
`site_id`, `endpoint`, `reason_code`, `created_at`), so probe traffic cannot
pollute the trail and that table can have its own retention period.

`ledger` is constrained to `write` | `deny` by `ck_site_audit_log_ledger`, and
`event_id` is unique (`uq_site_audit_log_event_id`): it is the replay key of the
fallback channel used when the deny INSERT fails.

| `result` | `reason_code` | When |
| --- | --- | --- |
| `ok` | NULL | the write committed |
| `denied` | `forbidden` | 403 by `require_site_permission` or by the self-review rule |
| `rejected` | `not_found` | 404 raised inside a route |
| `rejected` | `conflict` | 409 duplicate, or a 409 without a more specific code |
| `rejected` | `invalid_state` | 409 invalid or changed state (`invalid_state`, `media_upload_not_allowed_in_state`) |

`ck_site_audit_log_reason` allows only those four codes or NULL.
`commit_with_audit_check` verifies exactly one **write** row before commit and
returns 500 `audit_invariant_violation` without committing otherwise; a denied 403
records exactly one deny row, committed by the session teardown, and is never
counted by that guard.
`site_request_reject` rows carry `reason_code='invalid_request'`.

`before_hash` / `after_hash` are SHA-256 digests of a canonical JSON document of
the fields that changed, so the row proves an edit happened without storing the
content itself. `ip_hash` is `HMAC-SHA256(SITE_IP_HASH_KEY, client_host)`; the raw address is
never persisted.