"""The application exposes no audit read endpoint; DBA reads the table."""

from __future__ import annotations

from tests.support import ADMIN_ID, auth


def test_audit_logs_route_is_not_exposed(client):
    admin = auth(["site_admin"], ADMIN_ID)
    assert client.get("/api/site/audit-logs", headers=admin).status_code == 404
    spec = client.app.openapi()
    assert not any("audit-log" in path for path in spec["paths"])