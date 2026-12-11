"""Standard entry point for the offline and AC4 database test paths.

Two explicit paths:

    python scripts/offline_tests.py            # 27 tests, no database
    python scripts/offline_tests.py --with-db  # + tests/test_ac4_db_privileges.py (real PG)

The default run never touches a database. `--with-db` adds the AC4 database
privilege suite, which creates one throwaway schema and role, runs the real
GRANT/REVOKE statements and asserts that SELECT/UPDATE on site_audit_log fail
with SQLSTATE 42501. AC4 cannot be proven without PostgreSQL: the static SQL
scan in scripts/offline_selfcheck.py is a consistency check, not a privilege
verification.

Usage:
    python scripts/offline_tests.py --with-db    # reads SITE_TEST_* DSNs
    python scripts/offline_tests.py -x -q        # extra pytest args are forwarded

Exit codes: 0 all passed; 1 pytest failures; 2 missing --with-db environment.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

OFFLINE_TESTS = (
    "tests/test_unit_offline.py",
    "tests/test_hmac_mechanism.py",
    "tests/test_acceptance_offline.py",
    "tests/test_offline_selfcheck.py",
    # The request-size caps and the 0600 constant are configuration, so they are
    # provable without a database and run on every machine.
    "tests/test_body_caps_offline.py",
)

DB_TESTS = ("tests/test_ac4_db_privileges.py",)


def _run(files: list[str], extra: list[str]) -> int:
    cmd = [sys.executable, "-m", "pytest", "-q", *files, *extra]
    print("suite root:", ROOT)
    print("running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(ROOT))


def main(argv: list[str]) -> int:
    args = list(argv)
    with_db = "--with-db" in args
    if with_db:
        args.remove("--with-db")
    files = [name for name in OFFLINE_TESTS if (ROOT / name).is_file()]
    if not files:
        print("no offline test files found under", ROOT, file=sys.stderr)
        return 2
    if not with_db:
        print("mode: offline only (no database); AC4 privileges need --with-db")
        return _run(files, args)
    missing = [name for name in ("SITE_TEST_ADMIN_DB_URL", "SITE_TEST_DB_URL") if not os.environ.get(name)]
    if missing:
        message = (
            "AC4 runs real GRANT/REVOKE and a 42501 assertion, so it needs PostgreSQL: missing "
            + ", ".join(missing)
            + ". Set both DSNs (docker compose up -d, or ops/bootstrap_db.sh / scripts/dev_db.ps1) "
            + "and re-run; see docs/testing.md."
        )
        print(message, file=sys.stderr)
        return 2
    db_files = [name for name in DB_TESTS if (ROOT / name).is_file()]
    print("mode: offline + database (AC4 privilege suite)")
    return _run(files + db_files, args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
