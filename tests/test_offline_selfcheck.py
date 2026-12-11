"""The offline self-check entry point must pass without a database."""

from __future__ import annotations

from scripts.offline_selfcheck import run_checks


def test_offline_selfcheck_all_checks_pass():
    results = run_checks()
    assert len(results) == 6
    assert all(passed for _, passed in results), results