# Write endpoint to permission and audit map

Every row below is asserted by `tests/test_ac3_audit_coverage.py` in both
directions. An authorised call grows `site_audit_log` by exactly one row with
`result='ok'`; a call without the action grows it by exactly one row with
`result='denied'`, the same `action` and `target_type`, the caller as `actor_id`
and null `before_hash`/`after_hash`. The same file fails if a new `/api/site/`
write route appears in the OpenAPI document without a case here.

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

Every back-office write call that reaches the business write layer appends exactly
one `site_audit_log` row, whatever the outcome (2xx, 403, 404, 409). A call stopped
earlier by request validation (422) appends no audit row; it appends one row to
`site_request_reject` (`id`, `org_id`, `site_id`, `endpoint`, `reason_code`,
`created_at`) instead, so probe traffic cannot pollute the audit trail and that
table can have its own retention period.

| `result` | `reason_code` | When |
| --- | --- | --- |
| `ok` | NULL | the write committed |
| `denied` | `forbidden` | 403 by `require_site_permission` or by the self-review rule |
| `rejected` | `not_found` | 404 raised inside a route |
| `rejected` | `conflict` | 409 duplicate, or a 409 without a more specific code |
| `rejected` | `invalid_state` | 409 invalid or changed state (`invalid_state`, `media_upload_not_allowed_in_state`) |

`ck_site_audit_log_reason` allows only those four codes or NULL.
`commit_with_audit_check` verifies exactly one row before commit and returns 500
`audit_invariant_violation` without committing otherwise; a denied 403 is recorded
exactly once by the permission dependency and committed by the session teardown.
`site_request_reject` rows carry `reason_code='invalid_request'`.

`before_hash` / `after_hash` are SHA-256 digests of a canonical JSON document of
the fields that changed, so the row proves an edit happened without storing the
content itself. `ip_hash` is `HMAC-SHA256(SITE_IP_HASH_KEY, client_host)`; the raw address is
never persisted.
