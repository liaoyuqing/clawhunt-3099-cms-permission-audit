"""Owner-only handling for the local audit fallback file.

The fallback channel is a security-relevant artefact: every line carries an
actor id, a target id and a denial reason. It therefore gets POSIX mode 0600 on
creation and again on every open, so a file an operator created world readable
is tightened the first time the application touches it.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import IO


#: Only the owner may read or write the fallback file.
PRIVATE_FILE_MODE = 0o600


def _tighten(target: Path) -> None:
    """Re-apply the private mode; platforms without POSIX bits just no-op."""
    try:
        os.chmod(target, PRIVATE_FILE_MODE)
    except OSError:  # pragma: no cover - filesystem without mode support
        pass


def open_private_append(path: str | Path) -> IO[str]:
    """Open ``path`` for appending, creating it owner-only (0600)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, PRIVATE_FILE_MODE)
    _tighten(target)
    return os.fdopen(handle, "a", encoding="utf-8")


def write_private(path: str | Path, text: str) -> None:
    """Atomically replace ``path`` with owner-only content."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".tmp")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_FILE_MODE)
    _tighten(temporary)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)
