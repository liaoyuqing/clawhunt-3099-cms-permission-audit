#!/usr/bin/env sh
# One-shot database bootstrap for the acceptance suite.
#
# Creates the database, the owner and the runtime logins, applies the migration,
# grants the runtime role its least privilege and writes both test DSNs to the
# git-ignored .env.test. Every credential comes from the environment; a missing
# variable aborts before anything is created, and no password is ever written
# into a tracked file.
#
#   export DEV_DB_HOST=... DEV_DB_PORT=... DEV_DB_NAME=...
#   export DEV_DB_OWNER=... DEV_DB_OWNER_SECRET=...
#   export DEV_DB_APP_ROLE=... DEV_DB_APP_SECRET=...
#   ops/bootstrap_db.sh
set -eu

for name in DEV_DB_HOST DEV_DB_PORT DEV_DB_NAME DEV_DB_OWNER DEV_DB_OWNER_SECRET DEV_DB_APP_ROLE DEV_DB_APP_SECRET; do
  eval "value=\${$name:-}"
  if [ -z "$value" ]; then
    echo "$name is required: export it before running this script" >&2
    exit 2
  fi
done

cd "$(dirname "$0")/.."
python -m scripts.dev_db --schema "${DEV_DB_SCHEMA:-site}" --env-file .env.test

# The two DSNs the suite reads; the same values are in .env.test.
for name in SITE_TEST_ADMIN_DB_URL SITE_TEST_DB_URL; do
  grep "^$name=" .env.test
done
echo "export them with: set -a; . ./.env.test; set +a"
