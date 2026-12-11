# Membership site content permissions and audit

Back-office content workflow for a membership-space platform: three site roles
(`site_editor`, `site_reviewer`, `site_admin`), one permission dependency used by
every write endpoint, and an append-only audit table that records who did what to
which target.

## What the service guarantees

- Every `/api/site/` write endpoint declares `Depends(require_site_permission(action))`.
  A role without the action receives HTTP 403 with `detail.required_action`.
- An editor cannot approve or reject: the editor role never holds
  `content.approve` / `content.reject` (AC1).
- A reviewer cannot approve or reject a version they submitted themselves, unless
  `SITE_ALLOW_SELF_REVIEW=1`. The rule also applies to `site_admin`, which holds
  every action (AC2). The decision is stored in `site_audit_log.self_review`.
  Holding `content.approve` is not enough: the actor must differ from
  `submitted_by`, and stacking `site_editor` on `site_admin` does not change that.
- Every back-office write call that reaches the business write layer appends
  exactly one audit row, whichever way it ends: `ok` with `reason_code` NULL when
  it commits, `denied`/`forbidden` on 403, and `rejected` with `not_found`,
  `conflict` or `invalid_state` on a 404/409 raised inside a route (AC3).
  `commit_with_audit_check` verifies exactly one audit row before `commit()` and
  raises HTTP 500 `audit_invariant_violation` without committing when the count is
  not one, so no business change is persisted.
- A call stopped earlier, by request validation (422), never reaches the business
  layer and appends no audit row. It appends one row to `site_request_reject`
  (`invalid_request`), which keeps probe traffic out of the audit trail and gives
  that table its own retention.
- The request dependency owns one `Session` and one connection. A successful
  route adds its business changes and one **write-ledger** row to that session and
  commits once. A refusal never enters the write ledger: the permission dependency
  (403) and the exception handlers (404/409) add one **deny-ledger** row
  (`action='DENY'`, `reason_code`) and the same session commits during teardown.
  The two ledgers share the append-only table and are distinguished by
  `site_audit_log.ledger` (`write` | `deny`); a 422 enters neither and lands in
  `site_request_reject` only.
- `site_audit_log` has no update/delete route and no `updated_at`. The runtime
  database role is granted `INSERT` only on that table: the append-only writer
  can add rows but cannot read, edit or delete them. PostgreSQL rejects SELECT,
  UPDATE, DELETE, TRUNCATE and DDL with SQLSTATE 42501 (AC4), so `ip_hash` is
  write-only for the application and cannot be exported through the app role.

- `ip_hash` stores `HMAC-SHA256(SITE_IP_HASH_KEY, client address)` as 64 hex
  characters (`app/audit.py::ip_digest`). The trail can group requests from one
  client without storing an address. The key is read from the environment only:
  it never enters the database, a log line or the repository, and startup fails
  when it is missing. This is pseudonymisation, not anonymisation: rows written
  under one key are linkable while different keys separate deployments.
  Rotating the key is a one-line environment change; rows written before and
  after the switch cannot be joined, and a temporary offline dual-key analysis
  is the only bridge (no runtime path holds two keys). The column is write-only
  for the application role, so neither digest nor address leaves through the API.
- `site_audit_log.result` is an audit column beyond the requirement
  (`ok` / `denied` / `rejected`). The migration constrains it with
  `ck_site_audit_log_result` and no route updates a stored row, so the column
  stays append-only like the rest of the table. `ledger` is constrained to
  `write` | `deny` by `ck_site_audit_log_ledger`.
- A refusal is decided before its audit INSERT is attempted. If the database sink
  is unavailable (database down, `INSERT` revoked, a stubbed failure), the
  403/404/409 response stands and carries `X-Audit-Trail: write-failed`; the deny
  record is appended to the local **fallback channel**
  (`SITE_AUDIT_FALLBACK_PATH`, JSONL, one line per refusal: `event_id`,
  timestamp, ledger, actor, target, `reason_code`) and counted in
  `app.audit.AUDIT_WRITE_FAILURES`, never converted into a 500. A replay job runs
  at startup and every `SITE_AUDIT_REPLAY_SECONDS`; it inserts the records with a
  plain `INSERT` and treats a unique-`event_id` violation as already replayed, so
  it needs only the `INSERT` grant and is idempotent.
  `tests/test_audit_failure_does_not_mask_403.py` proves a stubbed failure, a real
  `REVOKE INSERT` with the fallback line, the replay, and replay twice.
  The file holds actor ids and denial reasons, so it is created owner-only:
  `app/secure_file.py` opens it with mode `0600` and re-tightens the mode on every
  append, and the replay rewrite keeps `0600` as well. On POSIX,
  `tests/test_audit_fallback_permissions.py` asserts `0600` for a new file, for a
  pre-existing `0644` file and for the rewritten file;
  `scripts/check_fallback_mode.py` prints the same three modes and exits non-zero
  when one differs (recorded Linux output in `docs/checks/posix-fallback-evidence.txt`).

## Request size limits

FastAPI parses a JSON or multipart body before any handler runs, so a size check
inside the handler is too late for memory: the body is already buffered. Two caps
close that gap:

- `SITE_MAX_BODY_BYTES` (default 8 MiB) is enforced by
  `app/limits.py::BodySizeLimitMiddleware` at the ASGI boundary. It rejects a
  declared `Content-Length` above the cap and counts the bytes of a chunked body
  while it streams, answering `413` with
  `{"detail": {"code": "request_body_too_large", "limit_bytes": N}}` before the
  application, the permission dependency or the audit layer is reached. Nothing
  oversized is buffered, validated or hashed, and no audit row is written.
- `SITE_MAX_UPLOAD_BYTES` (default 5 MiB) stays the per-file limit inside the
  media upload route, which answers `413 media_too_large` after the body cap was
  already satisfied.

Startup refuses a configuration where the body cap is below the upload cap,
because then no upload could ever pass. `tests/test_body_caps_offline.py` proves
the configuration rules and the ASGI guard without a database;
`tests/test_request_body_limit.py` proves the 413 response and the absent audit
row through the real app for a declared, a chunked and a media body.

`SITE_IP_HASH_KEY` (legacy alias `AUDIT_IP_SALT`) keys the digest;
`IAM_STUB_SECRET` is the root key of the stub
token, and the signing key is derived per role as `hmac(root, role)`: it is
derived, not shared, so rewriting the `role` claim of a token breaks the
signature. Both compare with `hmac.compare_digest`.
`tests/test_hmac_mechanism.py` checks the same address with the same salt twice,
a different salt, a different address, a token signed with another secret and a
forged role claim, all without a database.

## Layout

```
app/            FastAPI application, permission dependency, audit helper and guard
app/routers/    content lifecycle (8 writes), administration (4 writes)
alembic/        schema migration with role/permission seed data
ops/            least-privilege grant tool, bootstrap and initdb scripts for the runtime role
tests/          integration tests against PostgreSQL, one throwaway schema per run
docs/           permission matrix, endpoint map and verification notes
```

## Configuration

All configuration is read from environment variables; no secret is stored in the
repository.

| Variable | Required | Meaning |
| --- | --- | --- |
| `SITE_DB_URL` | yes | PostgreSQL DSN used by the migration owner and, in this demo, the API |
| `SITE_DB_SCHEMA` | no | schema that holds the tables (default `public`) |
| `SITE_IP_HASH_KEY` | yes | HMAC key for the digest stored in `ip_hash`; env-only, never stored or logged. Legacy alias `AUDIT_IP_SALT` |
| `IAM_STUB_ENABLED` | no | signed-token stub, default on outside production |
| `IAM_STUB_SECRET` | yes | HMAC key for `X-IAM-Token`; no default |
| `SITE_ALLOW_SELF_REVIEW` | no | `1` lets a reviewer approve their own version |
| `SITE_APP_ROLE` | production | runtime login; startup asserts current_user matches and has no audit UPDATE/DELETE/TRUNCATE |
| `SITE_ALLOW_OWNER_LOGIN` | no | `1` allows a development owner connection outside production |
| `SITE_MEDIA_ROOT` | no | directory for uploaded media (default `var/media`) |
| `SITE_MAX_BODY_BYTES` | no | hard cap on any request body, checked before parsing (default `8388608`, 8 MiB) |
| `SITE_MAX_UPLOAD_BYTES` | no | per-file media limit, must not exceed `SITE_MAX_BODY_BYTES` (default `5242880`, 5 MiB) |
| `SITE_AUDIT_FALLBACK_PATH` | no | append-only JSONL fallback for deny records when the DB sink fails (default `audit_fallback.jsonl`) |
| `SITE_AUDIT_REPLAY_SECONDS` | no | replay interval for the fallback channel (default `60`) |

Startup fails fast when `SITE_DB_URL`, `SITE_IP_HASH_KEY` or `IAM_STUB_SECRET` is
missing; the error names the variable and never prints its value. Production
startup also fails when `SITE_ENV=production` and the IAM stub is still enabled;
production requires `SITE_APP_ROLE`, and startup asserts that role cannot mutate
`site_audit_log`.

## Run

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

export SITE_DB_URL
export SITE_DB_SCHEMA=site
export SITE_IP_HASH_KEY
export IAM_STUB_SECRET

alembic upgrade head
# DBA creates site_app and sets its password through the deployment secret store.
python -m ops.grant_app_role --role site_app --schema site

uvicorn app.asgi:app --host 0.0.0.0 --port 8000
```

Point `SITE_DB_URL` at a database reachable from the host; the migration owner
creates the tables, and `ops.grant_app_role` grants the existing runtime login
least privilege (it never creates or changes passwords). The audit table receives
`INSERT` only; there is no audit read endpoint, and auditors read the table with
a separate owner connection.

## Test (local run)

The suite talks to a real PostgreSQL 16 instance, creates one throwaway schema
and one `site_test_app_<uuid8>` login for the session, then drops both.

1. Create the role and grants as the database owner:

```bash
export SITE_DB_URL="postgresql+psycopg://<owner>:<secret>@<host>:<port>/<db>"
psql "postgresql://<owner>:<secret>@<host>:<port>/<db>" -c 'CREATE SCHEMA cmstest_<uuid8>'
# DBA creates site_test_app_<uuid8> and sets its password; grant tool only grants.
python -m ops.grant_app_role --role site_test_app_<uuid8> --schema cmstest_<uuid8>
```

2. `SITE_TEST_ADMIN_DB_URL` = the owner DSN above; it only creates/drops the schema and role and runs the AC4 `has_table_privilege` checks.

3. `SITE_TEST_DB_URL` = the login the suite creates for itself; when it is absent the API tests skip.

Both DSNs are required together: when either one is missing, `tests/conftest.py::db_selfcheck` prints which variable is absent and the database tests skip instead of failing. `ops/bootstrap_db.sh` (or `scripts/dev_db.ps1` on Windows) creates both logins, migrates the schema, grants the runtime role and prints the two DSNs.

4. Run `python -m pytest -q`; fixtures create/drop the schema and role; `docs/verification.md` records `roles_before/after=[]` and `schemas_before/after=[]`.

The commands above are the manual equivalent of the fixtures; `pytest` does
not require the manual `CREATE SCHEMA` step. Recorded result: `88 passed in
83.04s (0:01:23)`.

Two offline paths; AC4 needs PostgreSQL, so no in-memory substitute is claimed:

- no database: `python scripts/offline_tests.py` -> `21 passed`, exit 0; the
  explicit equivalent is `python -m pytest -q tests/test_unit_offline.py
  tests/test_hmac_mechanism.py tests/test_acceptance_offline.py
  tests/test_offline_selfcheck.py`.
- with PostgreSQL: `python scripts/offline_tests.py --with-db` reads
  `SITE_TEST_ADMIN_DB_URL` / `SITE_TEST_DB_URL`, adds
  `tests/test_ac4_db_privileges.py` (real GRANT/REVOKE, SQLSTATE 42501) ->
  `25 passed`, exit 0; container equivalent `docker compose run --rm tests
  python scripts/offline_tests.py --with-db`.

`python scripts/offline_selfcheck.py` -> `passed=6/6`, `OFFLINE_SELFCHECK_EXIT=0`;
its AC4 item is only a static SQL consistency scan, not a privilege proof.
`docs/testing.md` covers the docker compose stack, manual provisioning and CI.

## Quick start (docker compose)

`docker-compose.yml` starts PostgreSQL 16 without a credential in the repository,
plus a `tests` service that runs the whole suite against it. Three commands:

```bash
export POSTGRES_PASSWORD=<throwaway cluster secret>
export POSTGRES_APP_PASSWORD=<throwaway runtime login secret>
export SITE_IP_HASH_KEY=<random hex>     # python -c "import secrets; print(secrets.token_hex(32))"
export IAM_STUB_SECRET=<another random hex>
```

```bash
docker compose up -d
docker compose run --rm tests
```

`ops/initdb/10-app-role.sh` runs on first start, creates the `site_app` runtime
login from `APP_ROLE`/`APP_PASSWORD` and grants it `CONNECT`. The `tests` service
then installs `requirements.txt` and runs `python -m scripts.container_tests`,
which assembles both DSNs from the separate host/port/name/user/password
variables, creates the throwaway schema, migrates it, grants the session login
and drops both at the end.

Without docker: `ops/bootstrap_db.sh` (Windows: `scripts/dev_db.ps1`) creates the
database, both logins, runs `alembic upgrade head` and
`python -m ops.grant_app_role`, then writes `SITE_TEST_ADMIN_DB_URL` and
`SITE_TEST_DB_URL` to the git-ignored `.env.test`. `docs/testing.md` lists the
manual steps, the CI equivalent, the offline subset and where AC4 needs the real
server.

## AC4 reproduction: create the restricted runtime role

Run as the migration owner. Set the login secret interactively with psql, so it
never enters the repository or the shell history:

```bash
psql "$SITE_ADMIN_DSN" -v db_name="$SITE_DB_NAME" <<'SQL'
CREATE ROLE site_app LOGIN;
GRANT CONNECT ON DATABASE :"db_name" TO site_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM site_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM site_app;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM site_app;
REVOKE USAGE, CREATE ON SCHEMA public FROM site_app;
GRANT USAGE ON SCHEMA site TO site_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA site TO site_app;
REVOKE ALL ON site.site_audit_log FROM site_app;
GRANT INSERT ON site.site_audit_log TO site_app;
REVOKE SELECT, UPDATE, DELETE, TRUNCATE ON site.site_audit_log FROM site_app;
SQL
```

Set the login secret interactively, so it never enters shell history or the repo:

```bash
psql "$SITE_ADMIN_DSN" -c "\\password site_app"
```

The role keeps normal write access to business tables and `INSERT` only on
the audit table, which is all the append-only writer needs: the success branch
and the 403 branch add their row with the same statement. The public schema is
closed at schema and object level, so the runtime login cannot read unrelated
public tables even though it shares the database. Reading the trail, and any
attempt to rewrite it, is refused by the database itself:

```bash
psql "$SITE_APP_DSN" -c "SELECT count(*) FROM site.site_audit_log"
# ERROR: permission denied for table site_audit_log (SQLSTATE 42501)
psql "$SITE_APP_DSN" -c "UPDATE site.site_audit_log SET action = 'changed'"
# ERROR: permission denied for table site_audit_log (SQLSTATE 42501)
```

The suite runs the same statements automatically: `python scripts/offline_tests.py
--with-db` -> `25 passed` (four AC4 cases, including the 42501 assertion).

The suite runs its API calls as this role, while a migration owner creates the
throwaway schema and grants access to it:

```bash
export SITE_TEST_ADMIN_DB_URL="postgresql+psycopg://postgres:${SITE_ADMIN_PASSWORD}@${SITE_DB_HOST}:${SITE_DB_PORT}/${SITE_DB_NAME}"
export SITE_TEST_DB_URL="postgresql+psycopg://site_app:<deployment-secret>@${SITE_DB_HOST}:${SITE_DB_PORT}/${SITE_DB_NAME}"
python -m pytest -q
```

After the reproduction, remove the role and anything it owns:

```bash
psql "$SITE_ADMIN_DSN" -c "DROP OWNED BY site_app" -c "DROP ROLE site_app"
```

## Documents

- `docs/permission-matrix.md` - role to action matrix and the 403 contract.
- `docs/api-permission-map.md` - every write endpoint, its action and audit target.
- `docs/verification.md` - commands, recorded output and the AC-to-test mapping.
- `docs/testing.md` - docker compose, manual provisioning, CI and the offline subset.
