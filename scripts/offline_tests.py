"""Standard entry point for the offline (no database) test suite.

Runs the four offline test files from the repository root so the invocation does
not depend on the caller's working directory, pytest rootdir discovery, or
`__init__.py` import layout.

Usage:
    python scripts/offline_tests.py            # run the offline suite
    python scripts/offline_tests.py -x -q      # extra pytest args are forwarded

Exit code: the pytest exit code (0 = all passed).
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

OFFLINE_TESTS = (
    "tests/test_unit_offline.py",
    "tests/test_hmac_mechanism.py",
    "tests/test_acceptance_offline.py",
    "tests/test_offline_selfcheck.py",
)


def main(argv: list[str]) -> int:
    files = [name for name in OFFLINE_TESTS if (ROOT / name).is_file()]
    if not files:
        print("no offline test files found under", ROOT, file=sys.stderr)
        return 2
    cmd = [sys.executable, "-m", "pytest", "-q", *files, *argv]
    print("offline suite root:", ROOT)
    print("running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
