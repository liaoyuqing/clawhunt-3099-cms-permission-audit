"""Safety: the audit fallback file is created owner-only (0600)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from app.audit import append_fallback
from app.config import Settings
from app.secure_file import PRIVATE_FILE_MODE, open_private_append, write_private

posix_only = pytest.mark.skipif(
    os.name != "posix", reason="POSIX mode bits do not exist on this platform"
)


def _settings(path: Path) -> Settings:
    return Settings(
        database_url="postgresql+psycopg://app:secret@db.example:5432/site",
        audit_ip_salt="salt",
        iam_stub_secret="secret",
        environment="test",
        audit_fallback_path=str(path),
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_private_mode_is_owner_only():
    assert PRIVATE_FILE_MODE == 0o600


@posix_only
def test_new_fallback_file_is_created_owner_only(tmp_path):
    path = tmp_path / "audit_fallback.jsonl"
    with open_private_append(path) as handle:
        handle.write("{}\n")
    assert _mode(path) == PRIVATE_FILE_MODE


@posix_only
def test_world_readable_fallback_file_is_tightened_on_open(tmp_path):
    path = tmp_path / "audit_fallback.jsonl"
    path.write_text("", encoding="utf-8")
    os.chmod(path, 0o644)
    assert _mode(path) == 0o644
    with open_private_append(path) as handle:
        handle.write("{}\n")
    assert _mode(path) == PRIVATE_FILE_MODE


@posix_only
def test_replay_rewrite_stays_owner_only(tmp_path):
    path = tmp_path / "audit_fallback.jsonl"
    path.write_text("stale line\n", encoding="utf-8")
    os.chmod(path, 0o644)
    write_private(path, "stale line\n")
    assert _mode(path) == PRIVATE_FILE_MODE
    assert path.read_text(encoding="utf-8") == "stale line\n"


@posix_only
def test_audit_fallback_record_is_owner_only(tmp_path):
    path = tmp_path / "audit_fallback.jsonl"
    values = {"event_id": "evt-fallback-1", "ledger": "deny", "result": "denied", "actor_id": "editor-1"}
    append_fallback(_settings(path), values, RuntimeError("database is unreachable"))
    assert _mode(path) == PRIVATE_FILE_MODE
    record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert record["event_id"] == "evt-fallback-1"
    assert record["fallback_reason"] == "RuntimeError"
    assert record["actor_id"] == "editor-1"
