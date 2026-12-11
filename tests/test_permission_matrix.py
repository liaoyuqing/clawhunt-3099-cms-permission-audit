"""The database seed and the code matrix must stay identical."""

from __future__ import annotations

from collections import defaultdict

from sqlalchemy import text

from app.permissions import ALL_ACTIONS, PERMISSION_DESCRIPTIONS, ROLE_PERMISSIONS


def test_seed_matrix_matches_code_matrix(admin_engine, schema):
    with admin_engine.connect() as conn:
        conn.execute(text('SET LOCAL search_path TO "' + schema + '"'))
        mapping = conn.execute(text("SELECT role_code, permission_code FROM site_role_permission")).all()
        permission_rows = conn.execute(text("SELECT code, description FROM site_permission")).all()

    seeded: dict[str, set[str]] = defaultdict(set)
    for role_code, permission_code in mapping:
        seeded[role_code].add(permission_code)
    expected = {role: set(permissions) for role, permissions in ROLE_PERMISSIONS.items()}
    assert dict(seeded) == expected

    described = {code: description for code, description in permission_rows}
    assert set(described) == set(ALL_ACTIONS)
    assert described == PERMISSION_DESCRIPTIONS
