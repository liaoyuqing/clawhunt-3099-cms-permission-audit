# Recorded checks

Every file here is the raw output of a command that was run on the delivery
host (Windows, Python 3.11.16, pytest 8.4.2, PostgreSQL 16) or inside the Linux
container noted below. Nothing is edited by hand; the numbers quoted in
`README.md`, `docs/testing.md` and `docs/verification.md` come from these files.

| File | Command | Result |
| --- | --- | --- |
| `pytest-full.txt` | `python -m pytest -q -p no:cacheprovider` with both `SITE_TEST_*` DSNs exported | `126 passed, 4 skipped in 139.30s`, exit 0 |
| `ac3-one-row-per-call.txt` | `python -m pytest -v tests/test_ac3_one_row_per_call.py tests/test_request_body_limit.py` | `31 passed in 50.64s`, exit 0 |
| `pytest-collect.txt` | `python -m pytest --collect-only -q` | `130 tests collected` |
| `offline-tests.txt` | `python scripts/offline_tests.py` | `27 passed`, exit 0 |
| `offline-with-db.txt` | `python scripts/offline_tests.py --with-db` | `31 passed`, exit 0 |
| `offline-selfcheck.txt` | `python scripts/offline_selfcheck.py` | `passed=6/6`, `OFFLINE_SELFCHECK_EXIT=0` |
| `posix-fallback-evidence.txt` | `docker run --rm -v <repo>:/src -w /src python:3.11-slim sh /src/.posix-evidence.sh` (script removed after the run) | `created_mode=0600`, `loose_before=0644`, `loose_after_open=0600`, `rewrite_mode=0600`, `5 passed` |

The four skips in `pytest-full.txt` are the POSIX mode-bit assertions of
`tests/test_audit_fallback_permissions.py`: Windows has no mode bits. The same
file runs 5/5 on Linux in `posix-fallback-evidence.txt`, which is why the
permission claim is backed by both runs rather than by a skip alone.
