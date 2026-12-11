"""Prove the audit fallback file is created owner-only (0600).

Usage: python scripts/check_fallback_mode.py [directory]

It only needs the standard library, so it runs on POSIX as well as Windows
(Windows has no POSIX mode bits; the script reports what the platform says).
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.secure_file import PRIVATE_FILE_MODE, open_private_append, write_private  # noqa: E402


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(tempfile.mkdtemp(prefix="audit-mode-"))
    root.mkdir(parents=True, exist_ok=True)
    created = root / "audit_fallback.jsonl"
    with open_private_append(created) as handle:
        handle.write("{}\n")
    mode_created = _mode(created)

    loose = root / "audit_fallback_loose.jsonl"
    loose.write_text("", encoding="utf-8")
    os.chmod(loose, 0o644)
    mode_before = _mode(loose)
    with open_private_append(loose) as handle:
        handle.write("{}\n")
    mode_after = _mode(loose)

    rewritten = root / "audit_fallback_rewrite.jsonl"
    write_private(rewritten, "kept\n")
    mode_rewritten = _mode(rewritten)

    print("platform=" + os.name)
    print("expected_mode=%04o" % PRIVATE_FILE_MODE)
    print("created_mode=%04o" % mode_created)
    print("loose_before=%04o" % mode_before)
    print("loose_after_open=%04o" % mode_after)
    print("rewrite_mode=%04o" % mode_rewritten)
    print("rewrite_content=" + rewritten.read_text(encoding="utf-8").strip())
    ok = os.name != "posix" or (
        mode_created == PRIVATE_FILE_MODE and mode_after == PRIVATE_FILE_MODE and mode_rewritten == PRIVATE_FILE_MODE
    )
    print("FALLBACK_MODE_EXIT=" + ("0" if ok else "1"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))