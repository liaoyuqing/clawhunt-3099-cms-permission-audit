#!/usr/bin/env sh
# Provision the development database and write the test DSNs to .env.test.
# Every credential comes from the environment; a missing variable aborts the run.
set -eu

: "${DEV_DB_HOST:?export DEV_DB_HOST}"
: "${DEV_DB_PORT:?export DEV_DB_PORT}"
: "${DEV_DB_NAME:?export DEV_DB_NAME}"
: "${DEV_DB_OWNER:?export DEV_DB_OWNER}"
: "${DEV_DB_OWNER_SECRET:?export DEV_DB_OWNER_SECRET}"
: "${DEV_DB_APP_ROLE:?export DEV_DB_APP_ROLE}"
: "${DEV_DB_APP_SECRET:?export DEV_DB_APP_SECRET}"

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python}"
"$PYTHON" -m scripts.dev_db --env-file .env.test

echo "load the DSNs with: set -a; . ./.env.test; set +a"
