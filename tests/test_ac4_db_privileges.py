"""AC4: the runtime role may append audit rows only; SELECT and every mutation fail."""

from __future__ import annotations

import uuid

import psycopg
import pytest

from sqlalchemy.engine import make_url

from tests.support import ADMIN_DB_URL, ORG_ID, SITE_ID


def _conninfo() -> str:
    return ADMIN_DB_URL.replace("postgresql+psycopg://", "postgresql://", 1)


def _app_conn(role: str, login_key: str, schema: str):
    base = make_url(ADMIN_DB_URL)
    conninfo = (
        "postgresql://" + role + ":" + login_key + "@" + base.host + ":" + str(base.port)
        + "/" + base.database + "?options=-csearch_path%3D" + schema
    )
    return psycopg.connect(conninfo, autocommit=True)


def test_app_role_privileges_are_insert_only(schema, app_role):
    """The five probes are t/f/f/f/f; SELECT and TRUNCATE are denied too."""
    role, login_key = app_role
    with _app_conn(role, login_key, schema) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO site_audit_log (id, org_id, site_id, actor_id, action, target_type, target_id, ip_hash)"
                " VALUES (%s, %s, %s, %s, 'probe.insert', 'probe', '1', %s)",
                (uuid.uuid4(), ORG_ID, SITE_ID, role, "d" * 64),
            )
            with pytest.raises(psycopg.Error) as select_error:
                cursor.execute("SELECT count(*) FROM site_audit_log")
            assert select_error.value.sqlstate == "42501"
            assert "permission denied for table site_audit_log" in str(select_error.value)
            cursor.execute(
                "SELECT has_table_privilege(current_user, %s, 'INSERT'),"
                " has_table_privilege(current_user, %s, 'SELECT'),"
                " has_table_privilege(current_user, %s, 'UPDATE'),"
                " has_table_privilege(current_user, %s, 'DELETE'),"
                " has_table_privilege(current_user, %s, 'TRUNCATE')",
                ((schema + ".site_audit_log",) * 5),
            )
            assert cursor.fetchone() == (True, False, False, False, False)
            cursor.execute("SELECT has_schema_privilege(current_user, %s, 'CREATE')", (schema,))
            assert cursor.fetchone()[0] is False


def test_app_role_can_connect_and_use_schema(schema, app_role):
    """The runtime role has CONNECT and can use only the application schema."""
    role, login_key = app_role
    with _app_conn(role, login_key, schema) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT has_database_privilege(current_user, current_database(), 'CONNECT'),"
                " has_schema_privilege(current_user, %s, 'USAGE'),"
                " has_table_privilege(current_user, %s, 'INSERT'),"
                " has_table_privilege(current_user, %s, 'SELECT')",
                (schema, schema + ".site_audit_log", schema + ".site_audit_log"),
            )
            assert cursor.fetchone() == (True, True, True, False)


def test_public_schema_is_revoked(schema, app_role):
    """The runtime role cannot use public or read tables that already exist there."""
    role, login_key = app_role
    with _app_conn(role, login_key, schema) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT has_schema_privilege(current_user, 'public', 'USAGE'),"
                " has_schema_privilege(current_user, 'public', 'CREATE')"
            )
            assert cursor.fetchone() == (False, False)
            cursor.execute(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')"
                " AND has_table_privilege(current_user, c.oid, 'SELECT')"
            )
            assert cursor.fetchone()[0] == 0


def test_update_by_app_role_raises_permission_denied(schema, app_role, engine):
    """The database rejects UPDATE with SQLSTATE 42501 and leaves the row intact."""
    role, login_key = app_role
    row_id = uuid.uuid4()
    with _app_conn(role, login_key, schema) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO site_audit_log (id, org_id, site_id, actor_id, action, target_type, target_id, ip_hash)"
                " VALUES (%s, %s, %s, %s, 'probe.survive', 'probe', '1', %s)",
                (row_id, ORG_ID, SITE_ID, role, "e" * 64),
            )
            with pytest.raises(psycopg.Error) as update_error:
                cursor.execute(
                    "UPDATE site_audit_log SET action = 'tampered' WHERE id = %s", (row_id,)
                )
            assert update_error.value.sqlstate == "42501"
            assert "permission denied for table site_audit_log" in str(update_error.value)
    with engine.connect() as conn:
        from sqlalchemy import text

        action = conn.execute(text("SELECT action FROM site_audit_log WHERE id = :id"), {"id": row_id}).scalar_one()
        assert action == "probe.survive"