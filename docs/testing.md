# Testing against PostgreSQL

The acceptance suite needs a real PostgreSQL 16 server, and the repository ships
three ways to get one. Pick one option; the offline subset runs without any
database.

## Why a real server is required

AC4 is a claim about database privileges: `has_table_privilege(role, table,
'UPDATE')` must return false and a refused `UPDATE` must raise SQLSTATE 42501.
Both are enforced by PostgreSQL itself, so a mock or an SQLite stand-in would
prove nothing. The API tests therefore run through a login that has exactly the
grants a deployment would give it.

## What one pytest session does

1. The owner DSN (`SITE_TEST_ADMIN_DB_URL`, falling back to `SITE_TEST_DB_URL`)
   creates one throwaway schema `cmstest_<uuid8>` and one login
   `site_test_app_<uuid8>`.
2. `alembic upgrade head` runs inside that schema only (`search_path` is pinned
   by `alembic/env.py`), so `public` is never touched.
3. `ops.grant_app_role.apply_grants` grants `CONNECT`, `USAGE` on the schema,
   DML on the seven business tables and `INSERT` only on `site_audit_log`, and
   revokes the whole `public` schema.
4. The API is built with `SITE_TEST_DB_URL`, i.e. it connects as that login;
   assertions read through the owner connection, so a test can check what the
   application role cannot do.
5. Teardown drops the schema with `CASCADE` and the login with `DROP OWNED BY`
   plus `DROP ROLE`, leaving `roles []` and `schemas []` behind.

## Option A: docker compose

`docker-compose.yml` starts PostgreSQL 16 and a `tests` container. No credential
is stored in the repository: compose refuses to start when a variable is unset.

```bash
export POSTGRES_PASSWORD=<password for the throwaway cluster>
export SITE_IP_HASH_KEY=<random hex>
export IAM_STUB_SECRET=<another random hex>

docker compose up -d
docker compose run --rm tests
```

The `tests` service installs `requirements.txt`, then runs
`python -m scripts.container_tests`, which assembles both DSNs from the separate
host/port/name/user/password variables and calls pytest. The compose file
therefore holds no DSN with credentials, and the pytest exit code is the exit
code of `docker compose run`.

## Option B: an existing PostgreSQL 16 server

`scripts/dev_db.py` does the provisioning and writes the two DSNs to the
git-ignored `.env.test`. Every credential is read from the environment and a
missing variable aborts the run before anything is created.

```bash
export DEV_DB_HOST=<host that serves PostgreSQL>
export DEV_DB_PORT=<port>
export DEV_DB_NAME=<database name>
export DEV_DB_OWNER=<owner login>
export DEV_DB_OWNER_SECRET=<owner password>
export DEV_DB_APP_ROLE=site_app
export DEV_DB_APP_SECRET=<password for the runtime login, credentials stay out of git>

scripts/dev_db.sh                  # Windows: powershell -File scripts/dev_db.ps1
set -a; . ./.env.test; set +a      # the PowerShell wrapper exports the variables itself
python -m pytest -q
```

The script performs exactly the manual DBA steps:

1. `CREATE DATABASE` when the database is absent.
2. `CREATE ROLE site_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`
   when the login is absent, otherwise `ALTER ROLE` to resynchronise the password.
3. `CREATE SCHEMA IF NOT EXISTS` for `DEV_DB_SCHEMA` (default `site`), then
   `alembic upgrade head` inside that schema.
4. `python -m ops.grant_app_role --role site_app --schema site`, which only
   grants; it never creates or changes a password, and exits 2 when the role is
   missing.
5. Write `SITE_TEST_ADMIN_DB_URL`, `SITE_TEST_DB_URL`, `SITE_IP_HASH_KEY` and
   `IAM_STUB_SECRET` to `.env.test`.

## Option C: CI

A CI job needs a PostgreSQL 16 service and the same two DSNs; the suite creates
and drops its own schema and role, so the job needs no fixture SQL:

```yaml
services:
  postgres:
    image: postgres:16
    env:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports: ['5432:5432']
    options: >-
      --health-cmd pg_isready --health-interval 2s --health-retries 30
env:
  SITE_TEST_ADMIN_DB_URL: postgresql+psycopg://postgres:${POSTGRES_PASSWORD}@postgres:5432/postgres
  SITE_TEST_DB_URL: postgresql+psycopg://postgres:${POSTGRES_PASSWORD}@postgres:5432/postgres
  SITE_IP_HASH_KEY: ${SITE_IP_HASH_KEY}
  IAM_STUB_SECRET: ${IAM_STUB_SECRET}
script: python -m pytest -q
```

## Offline subset: two explicit paths

`scripts/offline_tests.py` pins `cwd` to the repository root, names each test
file explicitly and forwards extra arguments to pytest, so the run does not
depend on the caller directory, pytest rootdir discovery or
`tests/__init__.py` import layout. Its exit code is pytest's exit code.

### (a) No database: `27 passed`

AC4 is a claim about PostgreSQL grants, so it cannot be verified here. This
path only runs the database-free logic tests:

```bash
python scripts/offline_tests.py
# suite root: <repo>
# running: ... -m pytest -q tests/test_unit_offline.py tests/test_hmac_mechanism.py tests/test_acceptance_offline.py tests/test_offline_selfcheck.py tests/test_body_caps_offline.py
# 27 passed in 0.37s          exit 0
python scripts/offline_selfcheck.py
# AC1..AC4 static checks ... passed=6/6   exit 0
```

`offline_selfcheck.py` item AC4 is a static scan of the grant/revoke SQL; it is
a consistency check, **not** a privilege verification.

### (b) With PostgreSQL: `31 passed`, including SQLSTATE 42501

`--with-db` adds `tests/test_ac4_db_privileges.py` (4 tests). That suite creates
a throwaway schema and login, applies `ops.grant_app_role`, then executes the
real statements: `SELECT`/`UPDATE`/`DELETE`/`TRUNCATE` on `site_audit_log` must
fail with `42501`, `INSERT` must succeed, and `UPDATE` must leave the existing
rows unchanged.

```bash
# existing server: export SITE_TEST_ADMIN_DB_URL and SITE_TEST_DB_URL (see Option B)
python scripts/offline_tests.py --with-db
# mode: offline + database (AC4 privilege suite)
# 31 passed in ...             exit 0
#
# docker compose equivalent:
docker compose up -d
docker compose run --rm tests python scripts/offline_tests.py --with-db
```

When `--with-db` is passed without the two DSNs the script prints which variable
is missing and exits 2 instead of silently skipping AC4.

`tests/conftest.py::db_selfcheck` is an autouse session fixture: when the DSN is
missing it prints one hint and the database-backed tests skip, they never fail.

## Test inventory

| File | Tests | Focus |
| --- | --- | --- |
| `tests/test_ac1_editor_cannot_approve.py` | 4 | AC1: the editor role never holds approve/reject |
| `tests/test_ac2_self_review.py` | 4 | AC2: nobody approves their own version, stacked roles included |
| `tests/test_ac3_audit_coverage.py` | 25 | AC3: one `result='ok'` row per successful write, one `denied` row per 403 |
| `tests/test_ac3_rejections.py` | 6 | AC3 layers: 422 -> `site_request_reject`, 404/409 -> `result='rejected'` with `reason_code`, 403 -> `forbidden`, 2xx -> NULL |
| `tests/test_ac3_one_row_per_call.py` | 27 | AC3: 24 calls (12 endpoints x allowed/refused) produce 24 rows, 12 write + 12 deny; a 422 and a 401 produce none |
| `tests/test_ac4_db_privileges.py` | 4 | AC4: INSERT only on the audit table, 42501 on SELECT/UPDATE, `public` closed |
| `tests/test_request_body_limit.py` | 4 | a declared, a chunked and an oversized media body answer 413 and add no audit row |
| `tests/test_body_caps_offline.py` | 6 | the two caps are read and validated; the ASGI guard never enters the app (no database) |
| `tests/test_audit_fallback_permissions.py` | 5 | the fallback file is `0600` on creation, after a loose open and after a replay rewrite (POSIX) |
| `tests/test_hmac_mechanism.py` | 6 | per-role derived keys, a rewritten role breaks the signature, digest stability |
| `tests/test_ip_hash_privacy.py` | 1 | the trail holds a digest and no raw address |
| `tests/test_audit_result_constraint.py` | 1 | `ck_site_audit_log_result` rejects values outside ok/denied/rejected |
| `tests/test_audit_api.py` | 1 | no audit read route is exposed |
| `tests/test_audit_guard.py` | 2 | the commit guard fails the request when the row count is not one |
| `tests/test_auth_and_scope.py` | 5 | signed token, expiry, tampering and scope isolation |
| `tests/test_permission_matrix.py` | 1 | the seeded role/permission tables match `ROLE_PERMISSIONS` |
| `tests/test_transaction_boundary.py` | 1 | a denied row shares the request transaction and disappears on rollback |
| `tests/test_acceptance_offline.py` | 4 | AC1-AC4 asserted from static logic without a server |
| `tests/test_offline_selfcheck.py` | 1 | the offline self-check script passes |
| `tests/test_unit_offline.py` | 10 | pure logic: matrix, 403 body, self-review, digest, audit count, settings |
| `tests/test_admin_scope.py` | 2 | `site_admin` holds all 12 actions (editing included) and can create a draft |
| `tests/test_audit_payload_privacy.py` | 3 | audit digests cover a whitelist; bodies, e-mails and phone numbers never enter |
| `tests/test_audit_failure_does_not_mask_403.py` | 2 | a stubbed or revoked audit INSERT still returns 403 with `X-Audit-Trail: write-failed`, plus the JSONL fallback line and an idempotent replay |
| `tests/test_audit_ledgers.py` | 3 | write ledger and deny ledger stay disjoint; a 422 enters neither |
| `tests/test_ip_hash_key_management.py` | 2 | the HMAC key is environment-only (legacy alias accepted); startup fails without it |

## Cleanup after a manual run

Fixtures drop what they create. If a run is interrupted, the leftovers are the
schema `cmstest_%` and the login `site_test_app_%`:

```sql
DROP SCHEMA IF EXISTS "cmstest_00000000" CASCADE;
DROP OWNED BY site_test_app_00000000;
DROP ROLE site_test_app_00000000;
```

## Recorded run

PostgreSQL 16.16, Python 3.11.9, pytest 8.4.2, one script run, exit code 0:

```
$ python -m pytest -q
........................................................................ [ 55%]
........ssss..............................................               [100%]
126 passed, 4 skipped, 1 warning in 139.30s (0:02:19)
```

The single warning is a Starlette deprecation notice about the bundled test
client, not a project warning. After the run, `pg_roles` and `pg_namespace` hold
no `site_test_app_%` role and no `cmstest_%` schema.

Offline, with no DSN exported:

```
$ python scripts/offline_tests.py
27 passed in 0.37s
$ python scripts/offline_tests.py --with-db
31 passed in 7.58s
$ python scripts/offline_selfcheck.py
[offline-selfcheck] passed=6/6
OFFLINE_SELFCHECK_EXIT=0
```
