"""Provision the development database the acceptance suite talks to.

Every credential is read from the environment; the script refuses to start when
one is missing, never prints a secret it did not generate, and writes the two
test DSNs to a git-ignored dotenv file so the caller can export them.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import psycopg
from psycopg import sql

from ops.grant_app_role import apply_grants

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "DEV_DB_HOST",
    "DEV_DB_PORT",
    "DEV_DB_NAME",
    "DEV_DB_OWNER",
    "DEV_DB_OWNER_SECRET",
    "DEV_DB_APP_ROLE",
    "DEV_DB_APP_SECRET",
)
GENERATED = ("SITE_IP_HASH_KEY", "IAM_STUB_SECRET")


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(name + " is required: export it before running this script")
    return value


def _dsn(host: str, port: str, database: str, user: str, secret: str) -> str:
    return (
        "postgresql://"
        + quote(user, safe="")
        + ":"
        + quote(secret, safe="")
        + "@"
        + host
        + ":"
        + port
        + "/"
        + database
    )


def _sqlalchemy(dsn: str) -> str:
    return dsn.replace("postgresql://", "postgresql+psycopg://", 1)


def _ensure_database(host: str, port: str, database: str, owner: str, secret: str) -> bool:
    """Create the database when it is absent; return True when it was created."""
    try:
        with psycopg.connect(_dsn(host, port, database, owner, secret), autocommit=True):
            return False
    except psycopg.OperationalError:
        pass
    with psycopg.connect(_dsn(host, port, "postgres", owner, secret), autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)),
        )
    return True


def _ensure_role(conn, role: str, secret: str) -> str:
    """Create the runtime login or resynchronise its password; return the action."""
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
    if exists is None:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(secret)
            )
        )
        return "created"
    conn.execute(
        sql.SQL("ALTER ROLE {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}").format(
            sql.Identifier(role), sql.Literal(secret)
        )
    )
    return "resynchronised"


def _ensure_schema(conn, schema: str) -> None:
    """The migration needs its schema to exist; identifiers are validated first."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema):
        raise SystemExit("DEV_DB_SCHEMA must match [a-z_][a-z0-9_]{0,62}")
    conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))


def _migrate(admin_dsn: str, schema: str) -> None:
    env = dict(os.environ)
    env["SITE_DB_URL"] = admin_dsn
    env["SITE_DB_SCHEMA"] = schema
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(ROOT),
        env=env,
        check=True,
    )


def provision(schema: str) -> dict[str, str]:
    host = _require("DEV_DB_HOST")
    port = _require("DEV_DB_PORT")
    database = _require("DEV_DB_NAME")
    owner = _require("DEV_DB_OWNER")
    owner_secret = _require("DEV_DB_OWNER_SECRET")
    app_role = _require("DEV_DB_APP_ROLE")
    app_secret = _require("DEV_DB_APP_SECRET")

    created = _ensure_database(host, port, database, owner, owner_secret)
    admin_dsn = _dsn(host, port, database, owner, owner_secret)
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        action = _ensure_role(conn, app_role, app_secret)
        _ensure_schema(conn, schema)
    _migrate(_sqlalchemy(admin_dsn), schema)
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        apply_grants(conn, app_role, schema)

    print("database " + database + (": created" if created else ": present"))
    print("role " + app_role + ": " + action)
    print("schema " + schema + ": migrated and granted")

    values = {
        "SITE_TEST_ADMIN_DB_URL": _sqlalchemy(admin_dsn),
        "SITE_TEST_DB_URL": _sqlalchemy(_dsn(host, port, database, app_role, app_secret)),
        "SITE_IP_HASH_KEY": (os.environ.get("SITE_IP_HASH_KEY") or os.environ.get("AUDIT_IP_SALT", "")).strip()
        or secrets.token_hex(32),
        "IAM_STUB_SECRET": os.environ.get("IAM_STUB_SECRET", "").strip() or secrets.token_hex(32),
    }
    return values


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision the development database and print the test DSNs")
    parser.add_argument("--schema", default=os.environ.get("DEV_DB_SCHEMA", "site"))
    parser.add_argument("--env-file", default=str(ROOT / ".env.test"))
    args = parser.parse_args(argv)

    values = provision(args.schema)
    lines = [name + "=" + value for name, value in values.items()]
    target = Path(args.env_file)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote " + str(target.name) + " with " + str(len(lines)) + " variables")
    print("load them with: set -a; . ./.env.test; set +a")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
