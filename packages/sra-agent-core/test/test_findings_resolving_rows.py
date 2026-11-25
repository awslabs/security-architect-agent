# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""resolving_rows answers what record_findings' own gate decides, on the same arguments.

A stand-in for record_findings asks before a call exactly when resolving_rows is non-empty, so
these tests pin that the helper and the tool agree: the rows the tool's gate would resolve are the
rows the helper returns, for a call that resolves one finding and for one that resolves none.
"""

from typing import Any, Dict, List
from unittest.mock import patch

import pytest
from conftest import resolving_approved

from sra_agent_core.checks import all_checks
from sra_agent_core.helpers.contracts import ErrorType
from sra_agent_core.tools.findings import (
    _record,
    read_findings,
    record_findings,
    resolving_rows,
)

ACCOUNT = "111111111111"
REGION = "us-east-1"
SCOPE = [{"account_id": ACCOUNT, "region": REGION}]

# Variant count of each complete regional check, so an entry names a branch when the check has more
# than one.
_REGIONAL = {
    check.check_id: len(check.remediation_variants)
    for check in all_checks()
    if check.is_regional and check.is_complete
}
if len(_REGIONAL) < 2:
    raise AssertionError("the registry has fewer than two complete regional checks to test with")
KEPT, DROPPED = sorted(_REGIONAL)[:2]


def _item(check_id: str) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "check_id": check_id,
        "region": REGION,
        "existing_value": "Not configured in this region",
        "gap_description": "SRA requires it in every enabled region",
    }
    if _REGIONAL[check_id] > 1:
        item["remediation_variant"] = 0
    return item


@pytest.fixture
def two_open(tmp_path):
    """A findings.json holding two open findings in SCOPE, written by the tool itself."""
    with (
        patch(f"{_record.__name__}.caller_account_id", return_value=(ACCOUNT, None)),
        patch(f"{_record.__name__}.account_names", return_value={ACCOUNT: "Log Archive"}),
    ):
        first = record_findings(
            findings=[_item(KEPT), _item(DROPPED)],
            assessed=SCOPE,
            working_directory=str(tmp_path),
            region=REGION,
        )
        assert first["status"] == "success", first
        yield tmp_path


def _key(row: Dict[str, Any]) -> str:
    return f"{row['check_id']}|{row['account_id']}|{row['region']}"


def _document(tmp_path) -> Dict[str, Any]:
    document, error = read_findings(tmp_path / ".sra")
    assert error is None
    return document


def _gate_rows(arguments: Dict[str, Any], tmp_path) -> List[str]:
    """The identities record_findings' gate computed for this call, read off the tool itself."""
    seen: List[List[Dict[str, Any]]] = []
    real = _record._resolving

    def _spy(*args, **kwargs):
        rows = real(*args, **kwargs)
        seen.append(rows)
        return rows

    with patch(f"{_record.__name__}._resolving", side_effect=_spy):
        record_findings(**arguments, working_directory=str(tmp_path), region=REGION)
    assert seen, "record_findings never reached its gate"
    return sorted(_key(row) for row in seen[0])


class TestResolvingRowsAgreesWithRecordFindings:
    def test_a_call_that_resolves_one_finding(self, two_open):
        arguments = {"findings": [_item(KEPT)], "assessed": SCOPE}
        helper = resolving_rows(_document(two_open), default_account_id=ACCOUNT, **arguments)
        assert [row["check_id"] for row in helper] == [DROPPED]
        assert sorted(_key(row) for row in helper) == _gate_rows(arguments, two_open)
        unconfirmed = record_findings(**arguments, working_directory=str(two_open), region=REGION)
        assert unconfirmed["error_type"] == ErrorType.CONFIRMATION_REQUIRED.value
        written = resolving_approved(record_findings)(
            **arguments, working_directory=str(two_open), region=REGION
        )
        assert written["data"]["resolved"] == len(helper) == 1

    def test_a_call_that_resolves_none(self, two_open):
        arguments = {"findings": [_item(KEPT), _item(DROPPED)], "assessed": SCOPE}
        helper = resolving_rows(_document(two_open), default_account_id=ACCOUNT, **arguments)
        assert helper == []
        assert _gate_rows(arguments, two_open) == []
        written = record_findings(**arguments, working_directory=str(two_open), region=REGION)
        assert written["status"] == "success"
        assert written["data"]["resolved"] == 0

    def test_an_unassessed_check_keeps_its_finding_open_in_both(self, two_open):
        arguments = {
            "findings": [_item(KEPT)],
            "assessed": SCOPE,
            "unassessed": [{"check_id": DROPPED, "account_id": ACCOUNT, "region": REGION}],
        }
        assert resolving_rows(_document(two_open), default_account_id=ACCOUNT, **arguments) == []
        assert _gate_rows(arguments, two_open) == []

    @pytest.mark.parametrize(
        "arguments",
        [
            {"findings": "not a list", "assessed": SCOPE},
            {"findings": [], "assessed": None},
            {"findings": [_item(KEPT)], "assessed": None, "unassessed": [{"check_id": DROPPED}]},
            {"findings": [_item(KEPT)], "assessed": [{"account_id": "nope", "region": REGION}]},
            {"findings": [_item(KEPT)], "assessed": SCOPE, "unassessed": [{"check_id": "nope"}]},
        ],
    )
    def test_a_call_the_tool_refuses_for_its_shape_resolves_nothing(self, two_open, arguments):
        assert resolving_rows(_document(two_open), default_account_id=ACCOUNT, **arguments) == []
        refused = record_findings(**arguments, working_directory=str(two_open), region=REGION)
        assert refused["error_type"] == ErrorType.VALIDATION.value

    def test_no_file_resolves_nothing(self):
        assert resolving_rows(None, [_item(KEPT)], SCOPE, default_account_id=ACCOUNT) == []
