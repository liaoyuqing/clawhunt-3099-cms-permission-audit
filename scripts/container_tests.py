"""Entry point for the compose tests service: build the DSNs, then run pytest.

The container receives host/port/name/user/password separately, so no DSN with
credentials is ever written into the repository or into the compose file.
"""

from __future__ import annotations

import os
import sys

PARTS = ("SITE_TEST_DB_HOST", "SITE_TEST_DB_PORT", "SITE_TEST_DB_NAME", "SITE_TEST_DB_USER", "SITE_TEST_DB_PASSWORD")


def build_dsn() -> str:
    values = {name: os.environ.get(name, "").strip() for name in PARTS}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise SystemExit("missing environment variables: " + ", ".join(missing))
    return (
        "postgresql+psycopg://"
        + values["SITE_TEST_DB_USER"]
        + ":"
        + values["SITE_TEST_DB_PASSWORD"]
        + "@"
        + values["SITE_TEST_DB_HOST"]
        + ":"
        + values["SITE_TEST_DB_PORT"]
        + "/"
        + values["SITE_TEST_DB_NAME"]
    )


def main() -> int:
    dsn = build_dsn()
    os.environ["SITE_TEST_ADMIN_DB_URL"] = dsn
    os.environ["SITE_TEST_DB_URL"] = dsn
    import pytest

    return int(pytest.main(["-q"]))


if __name__ == "__main__":
    raise SystemExit(main())
