"""AC3 counting contract: one audit row per backend write call, split by outcome.

The acceptance criterion reads "after each backend write call, site_audit_log
gains one row". These tests make that literal for the whole table instead of one
ledger at a time:

* a call admitted to the write layer adds exactly one row in total;
* 2xx lands in ledger=write, 403/404/409 lands in ledger=deny;
* calls stopped before the write layer (401 missing token, 413 oversized body,
  422 validation) add no audit row at all, so
  ``rows == calls admitted`` and ``write + deny == rows``.
"""

from __future__ import annotations

import pytest

from tests import test_ac3_audit_coverage as coverage
from tests.support import (
    EDITOR_ID,
    audit_deny_count,
    audit_ledger_counts,
    audit_total_count,
    auth,
    request_reject_count,
    unique_slug,
)

CASES = coverage.CASES
IDS = [case.name for case in CASES]


def _counts(engine) -> dict:
    ledgers = audit_ledger_counts(engine)
    return {"total": audit_total_count(engine), "write": ledgers["write"], "deny": ledgers["deny"]}


def _invoke(client, seed, case, headers):
    return client.request(
        case.method,
        coverage._path(case, seed),
        headers=headers,
        **case.build_request(seed),
    )


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_successful_call_adds_exactly_one_audit_row(client, engine, case):
    seed = coverage._seed(client, engine, case)
    before = _counts(engine)

    response = _invoke(client, seed, case, seed[case.actor])

    assert response.status_code < 300, response.text
    after = _counts(engine)
    assert after["total"] == before["total"] + 1, "one call, one row"
    assert after["write"] == before["write"] + 1
    assert after["deny"] == before["deny"]


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_denied_call_adds_exactly_one_audit_row(client, engine, case):
    seed = coverage._seed(client, engine, case)
    headers = seed["reviewer"] if case.actor == "editor" else seed["editor"]
    before = _counts(engine)

    response = _invoke(client, seed, case, headers)

    assert response.status_code == 403, response.text
    after = _counts(engine)
    assert after["total"] == before["total"] + 1, "a refused call is still one row"
    assert after["write"] == before["write"]
    assert after["deny"] == before["deny"] + 1


def test_rows_written_equal_calls_for_every_write_endpoint(client, engine):
    """12 endpoints x (one success + one refusal): rows == calls, split 12/12."""
    prepared = [(case, coverage._seed(client, engine, case)) for case in CASES]
    # Seed writes have their own audit rows: snapshot only after every fixture exists.
    before = _counts(engine)
    calls = 0
    for case, seed in prepared:
        allowed = _invoke(client, seed, case, seed[case.actor])
        assert allowed.status_code < 300, allowed.text
        calls += 1
        denied_headers = seed["reviewer"] if case.actor == "editor" else seed["editor"]
        refused = _invoke(client, seed, case, denied_headers)
        assert refused.status_code == 403, refused.text
        calls += 1

    after = _counts(engine)
    rows = after["total"] - before["total"]
    writes = after["write"] - before["write"]
    denials = after["deny"] - before["deny"]
    assert calls == 2 * len(CASES)
    assert rows == calls, "every admitted call added exactly one row"
    assert writes == len(CASES)
    assert denials == len(CASES)
    assert writes + denials == rows
    assert after["total"] == after["write"] + after["deny"]


def test_validation_failure_writes_no_audit_row(client, engine):
    """422 is stopped before the write layer: 0 audit rows, 1 reject row."""
    editor = auth(["site_editor"], EDITOR_ID)
    before = _counts(engine)
    rejects = request_reject_count(engine)

    response = client.post("/api/site/content-items", headers=editor, json={"title": "slug missing"})

    assert response.status_code == 422
    assert _counts(engine) == before
    assert request_reject_count(engine) == rejects + 1


def test_unauthenticated_call_writes_no_audit_row(client, engine):
    before = _counts(engine)

    response = client.post(
        "/api/site/content-items",
        json={"slug": unique_slug("anon"), "title": "anonymous", "body": "no token"},
    )

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "missing_token"
    assert _counts(engine) == before
