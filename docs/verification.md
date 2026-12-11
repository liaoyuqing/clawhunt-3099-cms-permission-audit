# Verification notes

Recorded on the delivery host, PostgreSQL 16.16, Python 3.11.9, pytest 8.4.2.

## Suite

```
$ python -m pytest -q
........................................................................ [ 81%]
................                                                         [100%]
88 passed in 95.36s (0:01:35)
```

`SITE_TEST_ADMIN_DB_URL` creates and drops each throwaway schema; the suite also
creates a session-scoped `site_test_app_<uuid8>` login, grants it, and drops it
with `DROP OWNED BY`/`DROP ROLE`. The AC4 cases reuse that session login.

## Offline subset

The offline checks need no database:

```
$ python scripts/offline_tests.py
21 passed in 0.28s
$ python scripts/offline_tests.py --with-db
25 passed in 5.71s
$ python scripts/offline_selfcheck.py
[offline-selfcheck] AC1 permission denial PASS
[offline-selfcheck] AC2 self-review denial PASS
[offline-selfcheck] AC3 one-row invariant PASS
[offline-selfcheck] AC4 static privilege SQL PASS
[offline-selfcheck] role matrix PASS
[offline-selfcheck] IAM full HMAC PASS
[offline-selfcheck] passed=6/6
OFFLINE_SELFCHECK_EXIT=0
```

## Acceptance criteria to tests

| AC | Behaviour | Tests |
| --- | --- | --- |
| AC1 | editor approve/reject returns 403 for own, other editor's and published versions | `tests/test_ac1_editor_cannot_approve.py` |
| AC2 | self review blocked unless allowed; admin not exempt | `tests/test_ac2_self_review.py` |
| AC3 | successful writes append exactly one write-ledger row (`ledger='write'`, `result='ok'`, NULL reason); 403/404/409 append one deny-ledger row (`ledger='deny'`, `action='DENY'`, `reason_code`), never counted as writes; a 422 enters neither ledger and lands in `site_request_reject` | `tests/test_ac3_audit_coverage.py`, `tests/test_ac3_rejections.py`, `tests/test_audit_ledgers.py` |
| AC4 | runtime role can INSERT only and cannot SELECT/UPDATE/DELETE/TRUNCATE audit rows; public schema is closed | `tests/test_ac4_db_privileges.py` |

Two ledgers: `tests/test_audit_ledgers.py` proves a successful write adds one
write-ledger row and no deny row, a refusal adds one deny-ledger row
(`action='DENY'`) and no write row, and a 422 adds neither while still appending
one `site_request_reject` row (`reason_code='invalid_request'`).
`tests/test_ac3_rejections.py` covers 404/409/409-invalid-state -> deny rows with
`not_found`, `conflict` and `invalid_state`, and 403 -> `forbidden`.
`ck_site_audit_log_reason` restricts the column to those codes or NULL and
`ck_site_audit_log_ledger` restricts the ledger to `write`/`deny`.

Fallback and replay: when the deny INSERT fails the refusal keeps its status and
the record is appended to `SITE_AUDIT_FALLBACK_PATH`; the startup/periodic replay
inserts it and treats a duplicate `event_id` as already replayed.
`tests/test_audit_failure_does_not_mask_403.py` proves the stubbed failure, a real
`REVOKE INSERT` that still returns 403 with `X-Audit-Trail: write-failed` plus the
fallback line, and an idempotent replay.

Role-derived token keys: `tests/test_hmac_mechanism.py` proves
`role_key(root, role) = hmac(root, role)` differs per role and that a token whose
`role` claim is rewritten from `site_editor` to `site_admin` fails verification.

Privacy and the result column: `tests/test_ip_hash_privacy.py` proves the trail
stores a 64-hex digest and that no raw client address reaches the table,
`tests/test_audit_result_constraint.py` proves `ck_site_audit_log_result` rejects
a value outside `ok`/`denied`/`rejected`, and `tests/test_unit_offline.py` checks the
HMAC property of `ip_digest` without a database. `app/audit.py::audit_payload`
projects before/after states onto an 18-field whitelist (a body only contributes
`body_sha256` + `body_len`); `tests/test_audit_payload_privacy.py` proves the
audit rows contain no article text, e-mail address or phone number literal.

Supporting suites: `tests/test_permission_matrix.py` (seed equals code),
`tests/test_admin_scope.py` (site_admin holds all 12 actions and can draft),
`tests/test_audit_api.py` (no audit route at all), `tests/test_auth_and_scope.py`
(signed token, org/site isolation, response never exposes `ip_hash`),
`tests/test_audit_guard.py` (commit guard rejects zero/two audit rows before commit),
`tests/test_acceptance_offline.py` (AC1-AC4 offline logic), `tests/test_offline_selfcheck.py`.

## Database privileges

`ops/grant_app_role.py` revokes all on `site_audit_log` and re-grants `INSERT`
only. It grants `CONNECT` on the current database and `USAGE` on the application
schema only. The public schema is closed with `REVOKE ALL ON ALL
TABLES/SEQUENCES/FUNCTIONS IN SCHEMA public` followed by `REVOKE USAGE, CREATE ON
SCHEMA public`, so tables that already exist in a shared public schema are not reachable
from the runtime login. `tests/test_ac4_db_privileges.py` creates a throwaway
login, proves INSERT works, asserts SELECT and UPDATE are rejected with SQLSTATE
`42501` (`permission denied for table site_audit_log`), asserts CONNECT and
application-schema USAGE are true, asserts public USAGE and CREATE are false with
no public table SELECT, and checks `has_table_privilege` returns
`(INSERT=true, SELECT=false, UPDATE=false, DELETE=false, TRUNCATE=false)` with no
CREATE privilege on the schema.

## Transaction boundary

`app/deps.py` obtains one `Session` per request. Successful routes add their
business rows and the single write-ledger row to that session and commit once.
For a 403, `app/permissions.py` only adds and flushes the deny-ledger row before
raising; `get_session` commits that same session during dependency teardown.
`tests/test_transaction_boundary.py` opens an explicit `engine.begin()`
transaction, calls `record_audit`, raises a simulated 403 inside the
transaction, and proves the rollback leaves no audit row.

The application also has no audit route at all, so no code path issues a SELECT,
an UPDATE or a DELETE against the table: `GET`, `PATCH` and `DELETE` on the old
collection answer 404 and the OpenAPI document has no audit path.
`test_update_by_app_role_raises_permission_denied` proves the database rejects a
statement written by hand and the seeded row is unchanged. Auditors read the
trail with an owner connection outside the application, which is why the runtime
role needs `INSERT` only: the success branch and the 403 branch both add a row,
and neither reads one back.

## Isolation

Each pytest run creates `cmstest_<uuid8>` and a session-scoped
`site_test_app_<uuid8>` login, runs `alembic upgrade head` inside the schema, and
ends with `DROP SCHEMA ... CASCADE`, `DROP OWNED BY`, and `DROP ROLE`. No test
writes to `public`.