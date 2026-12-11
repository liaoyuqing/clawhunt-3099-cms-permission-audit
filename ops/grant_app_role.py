"""Grant the runtime database account least privilege.

The migration owner creates the schema; the application connects with this role.
The role needs CONNECT on the database and USAGE on the application schema only.
The public schema is closed at schema and object level so unrelated public tables,
sequences and functions are not reachable from the runtime login. PostgreSQL still
refuses UPDATE, DELETE, TRUNCATE and DDL on the audit table from the runtime role.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

import psycopg
from psycopg import sql

IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
BUSINESS_TABLES = (
    "content_item",
    "content_version",
    "media_asset",
    "visit_slot",
    "lead_sync_job",
    "membership_application",
    "privacy_policy",
)


def _identifier(value: str, label: str) -> str:
    if not IDENTIFIER.match(value):
        raise ValueError(label + " must match " + IDENTIFIER.pattern)
    return value


def apply_grants(conn, role: str, schema: str) -> None:
    role = _identifier(role, "role")
    schema = _identifier(schema, "schema")
    role_ident = sql.Identifier(role)
    schema_ident = sql.Identifier(schema)
    database = conn.execute("SELECT current_database()").fetchone()[0]
    conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), role_ident))
    conn.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(role_ident))
    conn.execute(sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(role_ident))
    conn.execute(sql.SQL("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM {}").format(role_ident))
    conn.execute(sql.SQL("REVOKE USAGE, CREATE ON SCHEMA public FROM {}").format(role_ident))
    conn.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema_ident, role_ident))
    tables = sql.SQL(", ").join(
        sql.SQL("{}.{}").format(schema_ident, sql.Identifier(table)) for table in BUSINESS_TABLES
    )
    conn.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {} TO {}").format(tables, role_ident))
    audit = sql.SQL("{}.{}").format(schema_ident, sql.Identifier("site_audit_log"))
    conn.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(audit, role_ident))
    conn.execute(sql.SQL("GRANT INSERT ON TABLE {} TO {}").format(audit, role_ident))
    conn.execute(
        sql.SQL("REVOKE SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE {} FROM {}").format(
            audit, role_ident
        )
    )
    reject = sql.SQL("{}.{}").format(schema_ident, sql.Identifier("site_request_reject"))
    conn.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(reject, role_ident))
    conn.execute(sql.SQL("GRANT INSERT ON TABLE {} TO {}").format(reject, role_ident))
    conn.execute(
        sql.SQL("REVOKE SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE {} FROM {}").format(
            reject, role_ident
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Grant the site runtime role least privilege")
    parser.add_argument("--role", required=True)
    parser.add_argument("--schema", required=True)
    args = parser.parse_args(argv)
    url = os.environ.get("SITE_DB_URL") or os.environ.get("SITE_DB_ADMIN_URL")
    if not url:
        print("SITE_DB_URL is not set", file=sys.stderr)
        return 2
    url = url.replace("postgresql+psycopg://", "postgresql://", 1)
    try:
        with psycopg.connect(url, autocommit=True) as conn:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (args.role,)).fetchone()
            if exists is None:
                print("role " + args.role + " does not exist; create it as DBA and set its password through the deployment secret store", file=sys.stderr)
                return 2
            apply_grants(conn, args.role, args.schema)
    except (ValueError, psycopg.Error) as exc:
        print("grant failed: " + type(exc).__name__, file=sys.stderr)
        return 1
    print("granted role " + args.role + " on schema " + args.schema)
    print("role grants: CONNECT, USAGE on application schema only; public schema revoked")
    print("site_audit_log grants: INSERT only (SELECT/UPDATE/DELETE/TRUNCATE revoked)")
    print("site_request_reject grants: INSERT only (SELECT/UPDATE/DELETE/TRUNCATE revoked)")
    print("role password is managed outside the application")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
