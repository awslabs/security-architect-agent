# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the export_findings tool.

No mocking of the filesystem: the tool is I/O over .sra/findings.json, so these seed a real
record through record_findings and read the exported file back. Per test/README.md, moto and
@patch are for AWS behavior — the only patching here is of record_findings' identity lookup,
which is the one AWS call on the seeding path, and of its clock where a test turns on which run
produced a row.

The metadata block gets the most attention. A wrong count or a wrong timestamp is silent: the
export succeeds, the customer imports it, and nothing signals that the file describes a
different scope or a different run than it claims.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import confirmed, csv_body, resolving_approved, unwritable

from sra_agent_core.checks import REGISTRY_SOURCE, all_checks, get_check
from sra_agent_core.tools.findings import export_findings, record_findings

# These tests are about the exported file -- its rows, its filters, its metadata block --
# rather than about the confirmation gate, so the approval is stated once here instead of on
# every call site. The gate itself lives in test_steering_independence.py and test_gating.py.
export_confirmed = confirmed(export_findings)


# Distinct, ordered timestamps. Several tests turn on which run an export is dated by.
_T_EARLY = "2026-08-01T10:00:00+00:00"
_T_LATE = "2026-08-05T10:00:00+00:00"

_ACCOUNT = "111111111111"
_RECORD = "sra_agent_core.tools.findings._record"


def _single_variant(*, regional: bool, where=lambda check: True) -> str:
    """Find a real check id matching a predicate, to seed findings against.

    Named for when it required one remediation variant. Since upstream began giving most checks a
    default remediation beside their per-branch ones, that left one regional row in the registry,
    so any check is accepted now and ``record`` selects variant 0 of a multi-variant one, which
    record_findings requires. Looked up from the registry rather than hardcoded so a re-port that
    renumbers the checks does not rewrite this file.

    Args:
        regional: Whether the check reports per region rather than per account.
        where: Extra predicate over the CheckDefinition, for the service or severity a test
            needs to filter on.

    Returns:
        The check_id.

    Raises:
        AssertionError: If the registry holds no check of the requested shape. Called at import
            time, so this fails collection of the whole module rather than skipping it: every
            test here seeds through record_findings, and a registry that can no longer seed one
            is a finding about the registry. A skip would report the same condition as 70-odd
            tests that quietly did not run.
    """
    for check in all_checks():
        if check.is_complete and check.is_regional is regional and where(check):
            return check.check_id
    raise AssertionError(
        f"registry has no complete single-variant {'regional' if regional else 'global'} "
        f"check matching the requested shape"
    )


def _first_variant(check_id):
    """Select the first remediation branch for a check that has more than one.

    Args:
        check_id: The check being seeded.

    Returns:
        ``{"remediation_variant": 0}`` for a multi-variant check, which record_findings requires,
        and nothing for a single-variant one, which fills itself in.
    """
    return {"remediation_variant": 0} if len(get_check(check_id).remediation_variants) > 1 else {}


CHECK_A = _single_variant(regional=True)
SERVICE_A = get_check(CHECK_A).service
# A second service, so the service filter has something to exclude.
CHECK_B = _single_variant(regional=True, where=lambda c: c.service != SERVICE_A)
SERVICE_B = get_check(CHECK_B).service
# Two severities the registry actually publishes, so the severity filter is not asserting on a
# value a test invented.
HIGH_CHECK = _single_variant(regional=True, where=lambda c: c.severity == "HIGH")
MEDIUM_CHECK = _single_variant(regional=True, where=lambda c: c.severity == "MEDIUM")


def record(working_dir, check_id, region, *, at, assessed=None, findings=None):
    """Seed the record through the real writer, at a fixed observation time.

    Args:
        working_dir: The project directory holding .sra.
        check_id: The check to record a gap against.
        region: The region the gap was observed in.
        at: ISO timestamp this run is recorded as having observed the gap.
        assessed: Optional declared scope, as record_findings takes it.
        findings: Optional explicit findings list, overriding the single entry built from
            check_id and region — pass [] to declare a clean scope.

    Returns:
        record_findings' response, asserted to be a success.
    """
    batch = (
        findings
        if findings is not None
        else [
            {
                "check_id": check_id,
                "region": region,
                "existing_value": f"not configured in {region}",
                "gap_description": "SRA requires it",
                **_first_variant(check_id),
            }
        ]
    )
    with (
        patch(f"{_RECORD}.caller_account_id", return_value=(_ACCOUNT, None)),
        patch(f"{_RECORD}.account_names", return_value={_ACCOUNT: "Log Archive"}),
        patch(f"{_RECORD}.now_iso", return_value=at),
    ):
        response = resolving_approved(record_findings)(
            findings=batch,
            assessed=assessed,
            working_directory=str(working_dir),
            region="us-east-1",
        )
    assert response["status"] == "success", response
    return response


@pytest.fixture
def two_regions(tmp_path):
    """us-east-1 assessed early, eu-west-1 assessed later — one finding each."""
    record(tmp_path, CHECK_A, "us-east-1", at=_T_EARLY)
    record(tmp_path, CHECK_B, "eu-west-1", at=_T_LATE)
    return tmp_path


def exported(working_dir, export_format="json", **filters):
    """Run an export and return (response, parsed document)."""
    response = export_confirmed(
        export_format=export_format, working_directory=str(working_dir), **filters
    )
    assert response["status"] == "success", response
    return response, json.loads(Path(response["data"]["file_path"]).read_text())


class TestExportSuccess:
    def test_exports_every_region_when_unfiltered(self, two_regions):
        _, document = exported(two_regions)

        assert document["export_metadata"]["total_findings"] == 2
        assert sorted(f["region"] for f in document["findings"]) == ["eu-west-1", "us-east-1"]

    def test_reports_the_file_it_wrote(self, two_regions):
        response, _ = exported(two_regions)

        assert response["data"]["file_name"].startswith("sra-findings-")
        assert response["data"]["file_name"].endswith(".json")
        assert response["data"]["total_findings"] == 2

    def test_no_required_field_reaches_the_customer_empty(self, two_regions):
        """The hole the check registry closed, asserted where the customer actually sees it.

        Every one of these was empty in the exported file when the only producer was a model
        writing prose, and each is empty-able independently, so they are named individually
        rather than summarized.
        """
        _, document = exported(two_regions)

        for finding in document["findings"]:
            for field in (
                "check_id",
                "title",
                "service",
                "account_id",
                "account_name",
                "base_severity",
                "severity",
                "check_logic",
                "remediation_steps",
            ):
                assert finding[field], f"{field} exported empty"

    def test_csv_export_writes_the_header_and_one_row_per_finding(self, two_regions):
        response = export_confirmed(export_format="csv", working_directory=str(two_regions))

        lines = csv_body(
            Path(response["data"]["file_path"]).read_text(encoding="utf-8-sig")
        ).splitlines()

        assert lines[0].startswith("check_id,title,severity,service")
        assert len(lines) == 3  # header + 2 findings

    def test_a_resolved_finding_is_not_exported(self, two_regions):
        """The export is outstanding work, not everything ever assessed.

        Handing the customer a gap they have already fixed is worse than omitting it: they act
        on the file, and the record keeps the row either way.
        """
        record(
            two_regions,
            CHECK_A,
            "us-east-1",
            at=_T_LATE,
            findings=[],
            assessed=[{"account_id": _ACCOUNT, "region": "us-east-1"}],
        )

        _, document = exported(two_regions)

        assert [f["region"] for f in document["findings"]] == ["eu-west-1"]
        assert document["export_metadata"]["total_findings"] == 1

    def test_the_record_still_holds_the_resolved_row(self, two_regions):
        """Excluded from the export, kept in the history — that is what resolved means."""
        record(
            two_regions,
            CHECK_A,
            "us-east-1",
            at=_T_LATE,
            findings=[],
            assessed=[{"account_id": _ACCOUNT, "region": "us-east-1"}],
        )
        exported(two_regions)

        rows = json.loads((two_regions / ".sra" / "findings.json").read_text())["findings"]

        assert {row["status"] for row in rows} == {"open", "resolved"}


class TestExportValidation:
    def test_rejects_an_unsupported_format(self, two_regions):
        result = export_confirmed(export_format="pdf", working_directory=str(two_regions))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "export_format" in result["message"]

    def test_rejects_an_off_taxonomy_severity_filter(self, two_regions):
        result = export_confirmed(
            export_format="json", severity="URGENT", working_directory=str(two_regions)
        )

        assert result["status"] == "error"
        assert result["error_type"] == "validation"

    def test_missing_findings_file_is_a_validation_error(self, tmp_path):
        """The remedy is a caller action — run an assessment — not an environmental fix."""
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Run an assessment first" in result["message"]

    def test_a_document_with_no_findings_list_is_a_validation_error(self, sra_dir):
        (sra_dir / "findings.json").write_text(json.dumps({"schema_version": "1.0"}))

        result = export_confirmed(export_format="json", working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "findings schema" in result["message"]

    def test_an_unreadable_file_is_reported_not_exported_around(self, sra_dir):
        """The shared reader classifies it, so a corrupt file reads the same here as in a
        record or a session load rather than exporting as an empty file."""
        (sra_dir / "findings.json").write_text("not valid json{{{")

        result = export_confirmed(export_format="json", working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid JSON in findings.json" in result["message"]

    def test_rejects_a_non_string_filter(self, two_regions):
        result = export_confirmed(
            export_format="json", region=42, working_directory=str(two_regions)
        )

        assert result["status"] == "error"
        assert result["error_type"] == "validation"

    def test_rejects_a_working_directory_that_does_not_exist(self, tmp_path):
        """resolve_working_dir rejects the path before any read, so the export never runs."""
        result = export_confirmed(
            export_format="json", working_directory=str(tmp_path / "not-a-real-dir")
        )

        assert result["status"] == "error"
        assert result["error_type"] == "validation"


class TestExportMetadata:
    """The export is dated by the record it was taken from, never by when it was requested."""

    def test_dated_by_the_records_last_assessment(self, two_regions):
        _, document = exported(two_regions)

        assert document["export_metadata"]["assessment_timestamp"] == _T_LATE

    def test_first_assessed_at_is_the_records_created_at(self, two_regions):
        """Two runs, and the earlier one is what the customer's project was first assessed on."""
        _, document = exported(two_regions)

        assert document["export_metadata"]["first_assessed_at"] == _T_EARLY

    def test_exported_at_is_distinct_from_the_assessment(self, two_regions):
        """An export taken months later must not date the findings to the day it was asked for."""
        _, document = exported(two_regions)

        metadata = document["export_metadata"]
        assert metadata["exported_at"] != metadata["assessment_timestamp"]

    def test_a_filter_narrows_the_rows_and_not_the_provenance(self, two_regions):
        """One assessment history produced every row, so a filter cannot re-date what is left.

        Dating a us-east-1 export to the us-east-1 run would claim the file was produced by an
        assessment of that region alone, when what actually happened is one history filtered down.
        """
        _, document = exported(two_regions, region="us-east-1")

        metadata = document["export_metadata"]
        assert metadata["total_findings"] == 1
        assert metadata["assessment_timestamp"] == _T_LATE
        assert metadata["first_assessed_at"] == _T_EARLY

    def test_carries_the_check_set_that_graded_the_findings(self, two_regions):
        """So a check whose severity later changes cannot silently reinterpret an export
        already in the customer's hands."""
        _, document = exported(two_regions)

        assert document["export_metadata"]["checks_version"] == REGISTRY_SOURCE["commit"]

    def test_the_export_names_no_upstream_location(self, two_regions):
        """The pin is opaque on purpose: it identifies the check set, and says nothing about
        where the definitions came from. That attribution belongs at the package level, not in
        a file the customer forwards on."""
        response, _ = exported(two_regions)

        text = Path(response["data"]["file_path"]).read_text()
        assert "repo" not in text
        assert "github.com" not in text

    def test_a_record_with_no_timestamps_exports_null_not_now(self, sra_dir):
        """null is a real answer — a hand-authored file records no run — and back-filling it
        with the current time would make an assessment that never happened look like one that
        did."""
        (sra_dir / "findings.json").write_text(
            json.dumps({"schema_version": "1.0", "findings": []})
        )

        _, document = exported(sra_dir.parent)

        metadata = document["export_metadata"]
        assert metadata["assessment_timestamp"] is None
        assert metadata["first_assessed_at"] is None
        assert metadata["checks_version"] == ""

    def test_the_record_is_not_rewritten_by_an_export(self, two_regions):
        """The export is derived, never authoritative: only a recorded assessment may change the
        history. Taken with a filter applied, since that is the case where the export holds fewer
        rows than the record and writing back would silently narrow it."""
        before = (two_regions / ".sra" / "findings.json").read_bytes()

        exported(two_regions, region="us-east-1")

        assert (two_regions / ".sra" / "findings.json").read_bytes() == before


class TestExportFilters:
    def test_region_filter_narrows_the_findings(self, two_regions):
        _, document = exported(two_regions, region="us-east-1")

        assert document["export_metadata"]["total_findings"] == 1
        assert document["findings"][0]["region"] == "us-east-1"

    @pytest.mark.parametrize("spelling", ["US-EAST-1", "us-East-1", "  us-east-1  "])
    def test_region_filter_folds_the_callers_spelling(self, two_regions, spelling):
        """A recorded row's region is canonical, so an unfolded filter would match nothing."""
        _, document = exported(two_regions, region=spelling)

        assert document["export_metadata"]["total_findings"] == 1

    def test_recorded_filter_is_the_canonical_region(self, two_regions):
        _, document = exported(two_regions, region="US-EAST-1")

        assert document["export_metadata"]["export_filters"]["region"] == "us-east-1"

    def test_service_filter_matches_the_registrys_display_name(self, two_regions):
        _, document = exported(two_regions, service=SERVICE_A.lower())

        assert [f["service"] for f in document["findings"]] == [SERVICE_A]

    def test_severity_filter_selects_by_the_registrys_grade(self, two_regions):
        """The customer filters on a severity nothing in the batch authored."""
        record(two_regions, HIGH_CHECK, "ap-south-1", at=_T_LATE)
        record(two_regions, MEDIUM_CHECK, "ap-south-1", at=_T_LATE)

        _, document = exported(two_regions, region="ap-south-1", severity="MEDIUM")

        assert [f["check_id"] for f in document["findings"]] == [MEDIUM_CHECK]

    def test_account_filter_matches_the_resolved_account(self, two_regions):
        _, document = exported(two_regions, account=_ACCOUNT)

        assert document["export_metadata"]["total_findings"] == 2

    def test_another_account_matches_nothing(self, two_regions):
        _, document = exported(two_regions, account="999999999999")

        assert document["export_metadata"]["total_findings"] == 0

    def test_unfiltered_export_records_null_filters(self, two_regions):
        _, document = exported(two_regions)

        assert document["export_metadata"]["export_filters"] == {
            "account": None,
            "service": None,
            "region": None,
            "severity": None,
        }

    def test_filters_applied_matches_the_documents_metadata(self, two_regions):
        response, document = exported(two_regions, service=SERVICE_A.lower())

        assert response["data"]["filters_applied"] == document["export_metadata"]["export_filters"]


class TestTheDryRunStatesTheScope:
    """A count with no scope is the one summary the customer cannot check.

    findings_export.txt requires the confirmation to say which regions are in the file, because
    the customer keeps the export as the record: "3 open findings" approved against a
    single-region export reads afterwards as the whole assessment. The gate itself is tested in
    test_steering_independence.py.
    """

    def test_the_filters_are_named_with_their_values(self, two_regions):
        result = export_findings(
            export_format="csv",
            region="us-east-1",
            working_directory=str(two_regions),
        )

        assert "region \x02us-east-1\x03" in result["message"]
        assert "1 open findings" in result["message"]

    def test_every_filter_the_caller_set_appears(self, two_regions):
        """Sorted, so the summary of one set of filters always reads the same way."""
        result = export_findings(
            export_format="json",
            account=_ACCOUNT,
            region="us-east-1",
            service=SERVICE_A,
            working_directory=str(two_regions),
        )

        assert (
            f"account \x02{_ACCOUNT}\x03, region \x02us-east-1\x03, service \x02{SERVICE_A}\x03"
        ) in result["message"]

    def test_an_unfiltered_export_says_so_rather_than_saying_nothing(self, two_regions):
        """The whole-assessment case is the one worth being explicit about."""
        result = export_findings(export_format="csv", working_directory=str(two_regions))

        assert "no filters" in result["message"]
        assert "2 open findings" in result["message"]


class TestEmptyExport:
    def test_a_filter_matching_nothing_is_a_valid_export(self, two_regions):
        response, document = exported(two_regions, region="ap-south-1")

        assert response["data"]["total_findings"] == 0
        assert document["findings"] == []

    def test_csv_of_an_empty_export_is_header_only(self, two_regions):
        response = export_confirmed(
            export_format="csv", region="ap-south-1", working_directory=str(two_regions)
        )

        body = csv_body(Path(response["data"]["file_path"]).read_text(encoding="utf-8-sig"))

        assert len(body.splitlines()) == 1


class TestExportDoesNotDisturbTheRecord:
    def test_the_source_document_is_unchanged(self, two_regions):
        source = (two_regions / ".sra" / "findings.json").read_text()

        export_confirmed(
            export_format="json", region="us-east-1", working_directory=str(two_regions)
        )

        assert (two_regions / ".sra" / "findings.json").read_text() == source

    def test_the_export_lands_beside_sra_not_inside_it(self, two_regions):
        response, _ = exported(two_regions)

        assert Path(response["data"]["file_path"]).parent == two_regions


class TestExportWriteFailure:
    """A failed write is returned as an envelope, not raised — the export path's OSError branch."""

    def test_unwritable_project_directory_is_an_unexpected_error(self, two_regions):
        """The export writes to the project dir; a read-only one fails on create, not on read.

        No mock: a real permission denial (chmod, or an ACL on Windows) makes write_new_export's
        O_CREAT raise OSError. Skipped where it does not bite (root, or a filesystem that ignores
        mode bits), so the test never passes without actually exercising the branch.
        """
        with unwritable(Path(two_regions)):
            result = export_confirmed(export_format="json", working_directory=str(two_regions))

        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot write export file" in result["message"]


class TestTheExportDestination:
    """The gate names the real directory, and agent-configuration directories are refused."""

    def test_the_dry_run_names_the_resolved_directory(self, two_regions):
        result = export_findings(export_format="csv", working_directory=str(two_regions))
        assert str(two_regions.resolve()) in result["message"]

    def test_an_agent_configuration_directory_is_refused(self, tmp_path):
        steering = tmp_path / ".kiro" / "steering"
        steering.mkdir(parents=True)
        result = confirmed(export_findings)(export_format="csv", working_directory=str(steering))
        assert result["status"] == "error" and ".kiro" in result["message"]
        assert list(steering.iterdir()) == []
