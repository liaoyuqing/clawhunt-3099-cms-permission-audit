#!/usr/bin/env sh
# Runs once from /docker-entrypoint-initdb.d while the cluster is initialised.
# Creates the least-privilege runtime login when APP_ROLE and APP_PASSWORD are
# present; both come from the compose environment, never from this file.
set -eu

if [ -z "${APP_ROLE:-}" ] || [ -z "${APP_PASSWORD:-}" ]; then
  echo "APP_ROLE/APP_PASSWORD not set: skipping runtime login creation" >&2
  exit 0
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_role="$APP_ROLE" -v app_password="$APP_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L', :'app_role', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_role') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_role') \gexec
SQL
