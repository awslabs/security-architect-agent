# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Conformance tests for the four export files against the schemas in export_schemas.py.

Distinct from test_export_findings.py and test_export_user_stories.py, which test the export
*tools* -- their filters, their metadata arithmetic, their error paths. These test the *file*: the
shape a customer's importer, Jira mapping or spreadsheet template binds to. The two suites
overlap on a few assertions; this one fails when the shape changes, whether or not any tool
behaviour did.

Everything here drives the real tools end to end. Nothing hand-assembles a document, because a
hand-assembled document proves only that the schema matches the test's idea of the export. The
findings half patches the one AWS call on the seeding path (record_findings' identity lookup) and
its clock; nothing on the export path is mocked, and the user-story half needs no patching at all.

TestTheSchemaRejectsMalformedOutput mutates each valid document and asserts the schema refuses
it, so the passing cases above distinguish a real schema from an empty one.
"""

import json
from dataclasses import fields
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

import pytest
from conftest import confirmed
from export_schemas import (
    EPIC_FIELD_JSON_KEYS,
    FINDING_REQUIRED,
    FINDINGS_CSV_COLUMNS,
    FINDINGS_CSV_LIST_SEPARATOR,
    FINDINGS_EXPORT_SCHEMA,
    FINDINGS_FILTER_KEYS,
    FINDINGS_METADATA_REQUIRED,
    SEVERITIES,
    STATUSES,
    STORY_REQUIRED,
    USER_STORY_CSV_COLUMNS,
    USER_STORY_CSV_LIST_SEPARATOR,
    USER_STORY_EXPORT_SCHEMA,
    USER_STORY_METADATA_REQUIRED,
    UTF8_BOM,
    assert_invalid,
    assert_valid,
    csv_cells,
    csv_header,
    csv_row_count,
    replacing,
    without,
)

from sra_agent_core.checks import VALID_SEVERITIES, all_checks, get_check
from sra_agent_core.helpers.export_io import join_csv_list
from sra_agent_core.tools.export import export_user_stories
from sra_agent_core.tools.export._user_story_serializers import (
    _CSV_COLUMNS,
    _CSV_LIST_SEPARATOR,
    _UTF8_BOM,
)
from sra_agent_core.tools.findings import (
    REGION_GLOBAL,
    STATUS_OPEN,
    STATUS_RESOLVED,
    Finding,
    export_findings,
    record_findings,
)
from sra_agent_core.tools.findings._render import CSV_COLUMNS
from sra_agent_core.tools.plan._schema import EPIC_FIELD_NAMES, STORY_FIELD_NAMES, STORY_FIELDS

export_findings_confirmed = confirmed(export_findings)
export_stories_confirmed = confirmed(export_user_stories)

_ACCOUNT = "111111111111"
_RECORD = "sra_agent_core.tools.findings._record"
_OBSERVED_AT = "2026-08-01T10:00:00+00:00"


def _single_variant(where=lambda check: True) -> str:
    """Find a real regional check id matching a predicate, to seed findings against.

    Named for when it required one remediation variant. Since upstream began giving most checks a
    default remediation beside their per-branch ones, that left one regional row in the registry,
    so any check is accepted now and ``_seed_findings`` selects variant 0 of a multi-variant one,
    which record_findings requires. Looked up from the registry rather than hardcoded so a re-port
    that renumbers the checks does not rewrite this file. Mirrors test_export_findings.py.

    Args:
        where: Extra predicate over the CheckDefinition, for a test that needs a given service
            or severity.

    Returns:
        The check_id.

    Raises:
        AssertionError: If the registry holds no check of that shape. Called at import time, so
            this fails collection rather than skipping.
    """
    for check in all_checks():
        if check.is_complete and check.is_regional and where(check):
            return check.check_id
    raise AssertionError("registry has no complete regional check of that shape")


def _global_variant() -> str:
    """Find a real non-regional single-variant check id.

    Returns:
        The check_id.

    Raises:
        AssertionError: If the registry holds no check of that shape. Called at import time, so
            this fails collection rather than skipping.
    """
    for check in all_checks():
        if check.is_complete and not check.is_regional and len(check.remediation_variants) == 1:
            return check.check_id
    raise AssertionError("registry has no complete single-variant non-regional check")


CHECK_A = _single_variant()
CHECK_B = _single_variant(where=lambda c: c.service != get_check(CHECK_A).service)
CHECK_GLOBAL = _global_variant()


def _seed_findings(working_dir: Path, check_id: str, region: str) -> None:
    """Seed one finding through the real writer at a fixed observation time.

    Args:
        working_dir: The project directory that will hold .sra.
        check_id: The registry check to record a gap against.
        region: The region the gap was observed in.
    """
    with (
        patch(f"{_RECORD}.caller_account_id", return_value=(_ACCOUNT, None)),
        patch(f"{_RECORD}.account_names", return_value={_ACCOUNT: "Log Archive"}),
        patch(f"{_RECORD}.now_iso", return_value=_OBSERVED_AT),
    ):
        response = record_findings(
            findings=[
                {
                    "check_id": check_id,
                    "region": region,
                    "existing_value": f"not configured in {region}",
                    "gap_description": "SRA requires it",
                    **(
                        {"remediation_variant": 0}
                        if len(get_check(check_id).remediation_variants) > 1
                        else {}
                    ),
                }
            ],
            working_directory=str(working_dir),
            region="us-east-1",
        )
    assert response["status"] == "success", response


def _export(tool, working_dir: Path, export_format: str, **filters: str) -> str:
    """Run an export tool and read the file it wrote.

    Args:
        tool: The confirmed export tool to call.
        working_dir: The project directory to export from and into.
        export_format: "json" or "csv".
        **filters: Filter arguments forwarded to the tool.

    Returns:
        The exported file's text.
    """
    response = tool(export_format=export_format, working_directory=str(working_dir), **filters)
    assert response["status"] == "success", response
    # export_findings reports an absolute path; export_user_stories reports one relative to the
    # working directory. Joining against working_dir resolves both, since joining an absolute
    # path discards the base.
    # UTF-8 explicitly, as a customer's tool reads it: the locale default is cp1252 on Windows,
    # which decodes the CSV's BOM as three characters and breaks every header assertion.
    return (working_dir / response["data"]["file_path"]).read_text(encoding="utf-8")


_SAMPLE_PLAN: Dict[str, Any] = {
    "schema_version": "1.0",
    "created_at": "2026-07-01T00:00:00+00:00",
    "updated_at": "2026-07-15T10:00:00+00:00",
    "assessment_timestamp": "2026-07-01T09:00:00+00:00",
    "user_stories": [
        {
            "epic_id": "EPIC-01",
            "epic_title": "Organization-wide threat detection",
            "security_capability": "Threat detection",
            "epic_priority": "P0",
            "epic_business_value": "Malicious activity is detected in every account",
            "story_id": "US-001",
            "title": "Enable GuardDuty across the organization",
            "priority": "P0",
            "business_value": "New accounts are protected when they are created",
            "acceptance_criteria": [
                {
                    "given": "a new account joins the organization",
                    "when": "it finishes provisioning",
                    "then": "GuardDuty is enabled in it with no manual step",
                }
            ],
            "success_criteria": ["GuardDuty reports enabled in every member account"],
            "technical_requirements": ["A delegated GuardDuty administrator"],
            "definition_of_done": ["Auto-enable confirmed on a newly created account"],
            "dependencies": ["The security tooling account is delegated administrator"],
            "prescribed_remediation": ["Enable the organization detector"],
            "source": ["SRA-GUARDDUTY-01"],
            "grounded_in": ["sra://guardduty/organization"],
        },
        {
            "epic_id": "EPIC-01",
            "epic_title": "Organization-wide threat detection",
            "security_capability": "Threat detection",
            "epic_priority": "P0",
            "epic_business_value": "Malicious activity is detected in every account",
            "story_id": "US-002",
            "title": "Route GuardDuty findings to Security Hub",
            "priority": "P1",
            "business_value": "One place to triage",
            "acceptance_criteria": [
                {
                    "given": "a GuardDuty finding is raised",
                    "when": "it is published",
                    "then": "it appears in Security Hub",
                }
            ],
            "success_criteria": ["Findings visible in the delegated administrator account"],
            "technical_requirements": ["Security Hub enabled organization-wide"],
            "definition_of_done": ["A test finding is observed end to end"],
            "dependencies": ["GuardDuty is enabled"],
            "prescribed_remediation": ["Enable the Security Hub integration"],
            "source": ["SRA-SECURITYHUB-01"],
            "grounded_in": ["sra://securityhub/aggregation"],
        },
        {
            # A second epic, so epic grouping, epic_count and the CSV's denormalization are
            # exercised against more than one group.
            "epic_id": "EPIC-02",
            "epic_title": "Centralized logging",
            "security_capability": "Security assurance",
            "epic_priority": "P1",
            "epic_business_value": "Every account has an audit trail",
            "story_id": "US-003",
            "title": "Enable an organization CloudTrail",
            "priority": "P0",
            "business_value": "All API activity is recorded",
            "acceptance_criteria": [
                {
                    "given": "no organization trail exists",
                    "when": "the trail is deployed",
                    "then": "every account logs to it",
                }
            ],
            "success_criteria": ["One org trail, multi-region"],
            "technical_requirements": ["A log archive account"],
            "definition_of_done": ["Log file validation enabled"],
            "dependencies": ["The OU structure exists"],
            "prescribed_remediation": ["Create the organization trail"],
            "source": ["SRA-CLOUDTRAIL-01"],
            "grounded_in": ["sra://cloudtrail/organization"],
        },
    ],
}


def _write_plan(working_dir: Path, plan: Dict[str, Any]) -> None:
    """Write a plan to .sra/user-stories.json under a project directory.

    Args:
        working_dir: The project directory.
        plan: The plan envelope to persist.
    """
    sra = working_dir / ".sra"
    sra.mkdir(parents=True, exist_ok=True)
    (sra / "user-stories.json").write_text(json.dumps(plan, indent=2))


@pytest.fixture(scope="module")
def findings_exports(tmp_path_factory) -> Tuple[Dict[str, Any], str]:
    """Two findings in two regions, exported once as JSON and once as CSV.

    Module-scoped: every assertion here is read-only, and seeding plus two exports is the
    slowest thing in the file.

    Returns:
        (parsed JSON document, CSV text).
    """
    working_dir = tmp_path_factory.mktemp("findings")
    _seed_findings(working_dir, CHECK_A, "us-east-1")
    _seed_findings(working_dir, CHECK_B, "eu-west-1")
    document = json.loads(_export(export_findings_confirmed, working_dir, "json"))
    csv_text = _export(export_findings_confirmed, working_dir, "csv")
    return document, csv_text


@pytest.fixture(scope="module")
def story_exports(tmp_path_factory) -> Tuple[Dict[str, Any], str]:
    """The sample plan exported once as JSON and once as CSV.

    Returns:
        (parsed JSON document, CSV text).
    """
    working_dir = tmp_path_factory.mktemp("stories")
    _write_plan(working_dir, _SAMPLE_PLAN)
    document = json.loads(_export(export_stories_confirmed, working_dir, "json"))
    csv_text = _export(export_stories_confirmed, working_dir, "csv")
    return document, csv_text


class TestFindingsJsonSchema:
    """The findings JSON export validates against the recorded shape."""

    def test_the_export_validates(self, findings_exports):
        document, _ = findings_exports
        assert_valid(document, FINDINGS_EXPORT_SCHEMA)

    def test_every_metadata_field_is_present(self, findings_exports):
        document, _ = findings_exports
        assert tuple(document["export_metadata"]) == FINDINGS_METADATA_REQUIRED

    def test_both_provenance_timestamps_are_dated_by_the_assessment(self, findings_exports):
        document, _ = findings_exports
        metadata = document["export_metadata"]
        # Not the export time: an export taken months later must not re-date the findings.
        assert metadata["assessment_timestamp"] == _OBSERVED_AT
        assert metadata["first_assessed_at"] == _OBSERVED_AT
        assert metadata["exported_at"] != _OBSERVED_AT

    def test_all_four_filter_keys_are_present_and_null_when_unfiltered(self, findings_exports):
        document, _ = findings_exports
        filters = document["export_metadata"]["export_filters"]
        assert tuple(filters) == FINDINGS_FILTER_KEYS
        assert all(value is None for value in filters.values()), filters

    def test_total_findings_counts_the_rows_actually_emitted(self, findings_exports):
        document, _ = findings_exports
        assert document["export_metadata"]["total_findings"] == len(document["findings"])

    def test_every_row_carries_every_field(self, findings_exports):
        document, _ = findings_exports
        for finding in document["findings"]:
            assert tuple(finding) == FINDING_REQUIRED, finding.get("check_id")

    def test_only_open_findings_are_exported(self, findings_exports):
        document, _ = findings_exports
        assert [f["status"] for f in document["findings"]] == [STATUS_OPEN, STATUS_OPEN]

    def test_resolved_at_is_empty_on_an_open_row(self, findings_exports):
        document, _ = findings_exports
        assert all(f["resolved_at"] == "" for f in document["findings"])

    def test_a_resolved_status_is_admitted_by_the_schema(self, findings_exports):
        # The record holds resolved rows, so the schema describes one even though the export
        # carries only open findings.
        document, _ = findings_exports
        assert_valid(
            replacing(document, ["findings", 0, "status"], STATUS_RESOLVED), FINDINGS_EXPORT_SCHEMA
        )

    @pytest.mark.parametrize("field", ("assessment_timestamp", "first_assessed_at"))
    def test_a_null_provenance_timestamp_is_accepted(self, findings_exports, field):
        # Null means the file records no assessment run, unlike exported_at, which the writer
        # always knows.
        document, _ = findings_exports
        assert_valid(replacing(document, ["export_metadata", field], None), FINDINGS_EXPORT_SCHEMA)

    def test_a_global_scope_finding_exports_and_validates(self, tmp_path):
        # A check that reports once per account records REGION_GLOBAL rather than a region code.
        _seed_findings(tmp_path, CHECK_GLOBAL, REGION_GLOBAL)
        document = json.loads(_export(export_findings_confirmed, tmp_path, "json"))
        assert_valid(document, FINDINGS_EXPORT_SCHEMA)
        assert [f["region"] for f in document["findings"]] == [REGION_GLOBAL]

    def test_a_global_and_a_regional_finding_export_side_by_side(self, tmp_path):
        _seed_findings(tmp_path, CHECK_A, "us-east-1")
        _seed_findings(tmp_path, CHECK_GLOBAL, REGION_GLOBAL)
        document = json.loads(_export(export_findings_confirmed, tmp_path, "json"))
        assert_valid(document, FINDINGS_EXPORT_SCHEMA)
        assert sorted(f["region"] for f in document["findings"]) == [REGION_GLOBAL, "us-east-1"]


class TestFindingsCsvSchema:
    """The findings CSV export matches its column contract."""

    def test_the_header_is_the_column_contract_in_order(self, findings_exports):
        _, csv_text = findings_exports
        assert csv_header(csv_text) == FINDINGS_CSV_COLUMNS

    def test_one_row_per_finding(self, findings_exports):
        document, csv_text = findings_exports
        assert csv_row_count(csv_text) == len(document["findings"])

    def test_a_list_valued_field_is_semicolon_joined(self, tmp_path):
        # remediation_steps is stored as one string, so a list there is a hand-edited record
        # rather than one this package wrote. read_findings checks only schema_version, so the
        # row reaches the renderer untyped and its isinstance branch joins the list.
        _seed_findings(tmp_path, CHECK_A, "us-east-1")
        record_path = tmp_path / ".sra" / "findings.json"
        record = json.loads(record_path.read_text())
        steps = ["first step", "second step"]
        record["findings"][0]["remediation_steps"] = steps
        record_path.write_text(json.dumps(record))

        csv_text = _export(export_findings_confirmed, tmp_path, "csv")
        assert csv_cells(csv_text, "remediation_steps") == [FINDINGS_CSV_LIST_SEPARATOR.join(steps)]

    def test_a_formula_triggering_cell_is_neutralized(self, tmp_path):
        # existing_value is model-authored, and the renderer passes every cell through
        # neutralize_csv_formula, which prefixes a quote so a spreadsheet reads it as text.
        _seed_findings(tmp_path, CHECK_A, "us-east-1")
        record_path = tmp_path / ".sra" / "findings.json"
        record = json.loads(record_path.read_text())
        record["findings"][0]["existing_value"] = "=cmd|'/c calc'!A0"
        record_path.write_text(json.dumps(record))

        csv_text = _export(export_findings_confirmed, tmp_path, "csv")
        assert csv_cells(csv_text, "existing_value") == ["'=cmd|'/c calc'!A0"]

    def test_an_export_with_no_findings_is_header_only(self, tmp_path):
        _seed_findings(tmp_path, CHECK_A, "us-east-1")
        csv_text = _export(export_findings_confirmed, tmp_path, "csv", account="999999999999")
        assert csv_header(csv_text) == FINDINGS_CSV_COLUMNS
        assert csv_row_count(csv_text) == 0


class TestUserStoryJsonSchema:
    """The user story JSON export validates against the recorded shape."""

    def test_the_export_validates(self, story_exports):
        document, _ = story_exports
        assert_valid(document, USER_STORY_EXPORT_SCHEMA)

    def test_every_metadata_field_is_present(self, story_exports):
        document, _ = story_exports
        assert tuple(document["export_metadata"]) == USER_STORY_METADATA_REQUIRED

    def test_the_format_key_is_named_format_not_export_format(self, story_exports):
        document, _ = story_exports
        # The dataclass field is export_format; the emitted key is format.
        assert document["export_metadata"]["format"] == "json"
        assert "export_format" not in document["export_metadata"]

    def test_stories_are_grouped_under_their_epics(self, story_exports):
        document, _ = story_exports
        grouped = {
            epic["epic_id"]: [story["story_id"] for story in epic["stories"]]
            for epic in document["epics"]
        }
        assert grouped == {"EPIC-01": ["US-001", "US-002"], "EPIC-02": ["US-003"]}

    def test_the_epic_keys_are_the_hoisted_renamed_fields(self, story_exports):
        document, _ = story_exports
        for epic in document["epics"]:
            assert tuple(epic) == tuple(EPIC_FIELD_JSON_KEYS.values()) + ("stories",)

    def test_an_epic_field_does_not_also_appear_on_a_story(self, story_exports):
        document, _ = story_exports
        # epic_title/epic_priority/epic_business_value are denormalized onto every story on disk
        # and in the CSV, and hoisted out in the JSON. A story still carrying one means the hoist
        # dropped a field rather than moving it.
        for epic in document["epics"]:
            for story in epic["stories"]:
                leaked = [name for name in EPIC_FIELD_NAMES if name in story]
                assert not leaked, f"{story['story_id']} still carries {leaked}"

    def test_every_story_carries_every_field(self, story_exports):
        document, _ = story_exports
        for epic in document["epics"]:
            for story in epic["stories"]:
                assert tuple(story) == STORY_REQUIRED, story["story_id"]

    def test_the_counts_match_the_emitted_structure(self, story_exports):
        document, _ = story_exports
        metadata = document["export_metadata"]
        assert metadata["epic_count"] == len(document["epics"])
        assert metadata["story_count"] == sum(len(e["stories"]) for e in document["epics"])

    def test_identifiers_are_unique(self, story_exports):
        document, _ = story_exports
        epic_ids = [epic["epic_id"] for epic in document["epics"]]
        story_ids = [s["story_id"] for e in document["epics"] for s in e["stories"]]
        assert len(epic_ids) == len(set(epic_ids))
        assert len(story_ids) == len(set(story_ids))

    def test_acceptance_criteria_keep_their_structure(self, story_exports):
        document, _ = story_exports
        criterion = document["epics"][0]["stories"][0]["acceptance_criteria"][0]
        assert tuple(criterion) == ("given", "when", "then")

    # "P0" is not in the list: _SAMPLE_PLAN's US-001 already carries it. These are the values the
    # fixture does not cover.
    @pytest.mark.parametrize("priority", ["High", ""])
    def test_an_off_scheme_priority_still_exports_and_validates(self, tmp_path, priority):
        # plan._schema declares priority as a free-form optional scalar and nothing validates it
        # on write, so both of these are legitimate output.
        plan = replacing(_SAMPLE_PLAN, ["user_stories", 0, "priority"], priority)
        _write_plan(tmp_path, plan)
        document = json.loads(_export(export_stories_confirmed, tmp_path, "json"))
        assert_valid(document, USER_STORY_EXPORT_SCHEMA)
        assert document["epics"][0]["stories"][0]["priority"] == priority

    def test_an_absent_priority_exports_as_empty_rather_than_missing(self, tmp_path):
        plan = without(_SAMPLE_PLAN, "user_stories", 0, "priority")
        _write_plan(tmp_path, plan)
        document = json.loads(_export(export_stories_confirmed, tmp_path, "json"))
        assert_valid(document, USER_STORY_EXPORT_SCHEMA)
        assert document["epics"][0]["stories"][0]["priority"] == ""


class TestUserStoryCsvSchema:
    """The user story CSV export matches its column contract."""

    def test_the_header_is_the_column_contract_in_order(self, story_exports):
        _, csv_text = story_exports
        assert csv_header(csv_text) == USER_STORY_CSV_COLUMNS

    def test_one_row_per_story_across_every_epic(self, story_exports):
        document, csv_text = story_exports
        assert csv_row_count(csv_text) == document["export_metadata"]["story_count"]

    def test_epic_identity_is_denormalized_onto_every_row(self, story_exports):
        _, csv_text = story_exports
        assert csv_cells(csv_text, "epic_id") == ["EPIC-01", "EPIC-01", "EPIC-02"]

    def test_array_fields_are_joined_on_semicolon_space(self, tmp_path):
        values = ["first", "second"]
        plan = replacing(_SAMPLE_PLAN, ["user_stories", 0, "success_criteria"], values)
        _write_plan(tmp_path, plan)
        csv_text = _export(export_stories_confirmed, tmp_path, "csv")
        assert csv_cells(csv_text, "success_criteria")[0] == (
            USER_STORY_CSV_LIST_SEPARATOR.join(values)
        )

    def test_acceptance_criteria_render_as_given_when_then(self, story_exports):
        _, csv_text = story_exports
        assert csv_cells(csv_text, "acceptance_criteria")[0] == (
            "GIVEN a new account joins the organization "
            "WHEN it finishes provisioning "
            "THEN GuardDuty is enabled in it with no manual step"
        )

    def test_the_file_opens_with_a_utf8_bom(self, story_exports):
        _, csv_text = story_exports
        assert csv_text.startswith(UTF8_BOM)


class TestSeverityFields:
    """Both severities reach the JSON export and carry the same value."""

    def test_both_severity_fields_are_present_and_in_the_taxonomy(self, findings_exports):
        document, _ = findings_exports
        for finding in document["findings"]:
            assert finding["severity"] in SEVERITIES
            assert finding["base_severity"] in SEVERITIES

    def test_the_effective_severity_matches_the_base_until_a_modifier_exists(
        self, findings_exports
    ):
        document, _ = findings_exports
        # Equal by construction: Finding.from_check sets both from the same registry value.
        for finding in document["findings"]:
            assert finding["severity"] == finding["base_severity"]

    def test_the_base_severity_is_the_registrys_published_value(self, findings_exports):
        document, _ = findings_exports
        # The registry publishes the severity; nothing on the record path lets a caller supply one.
        for finding in document["findings"]:
            assert finding["base_severity"] == get_check(finding["check_id"]).severity


class TestTheSchemaRejectsMalformedOutput:
    """The schemas fail on a missing field, a wrong type, or a broken structure."""

    # No positive control here: assert_invalid fails with "expected ... to reject this document,
    # but it validated", so a mutation helper that stopped mutating turns every test below red.
    # The unmutated documents are validated by the two test_the_export_validates cases above.

    @pytest.mark.parametrize("field", FINDINGS_METADATA_REQUIRED)
    def test_a_missing_metadata_field_is_refused(self, findings_exports, field):
        document, _ = findings_exports
        error = assert_invalid(without(document, "export_metadata", field), FINDINGS_EXPORT_SCHEMA)
        assert field in error.message

    @pytest.mark.parametrize("field", FINDING_REQUIRED)
    def test_a_missing_finding_field_is_refused(self, findings_exports, field):
        document, _ = findings_exports
        error = assert_invalid(without(document, "findings", 0, field), FINDINGS_EXPORT_SCHEMA)
        assert field in error.message

    @pytest.mark.parametrize("field", STORY_REQUIRED)
    def test_a_missing_story_field_is_refused(self, story_exports, field):
        document, _ = story_exports
        error = assert_invalid(
            without(document, "epics", 0, "stories", 0, field), USER_STORY_EXPORT_SCHEMA
        )
        assert field in error.message

    @pytest.mark.parametrize("field", USER_STORY_METADATA_REQUIRED)
    def test_a_missing_story_metadata_field_is_refused(self, story_exports, field):
        document, _ = story_exports
        error = assert_invalid(
            without(document, "export_metadata", field), USER_STORY_EXPORT_SCHEMA
        )
        assert field in error.message

    @pytest.mark.parametrize("field", tuple(EPIC_FIELD_JSON_KEYS.values()))
    def test_a_missing_epic_field_is_refused(self, story_exports, field):
        document, _ = story_exports
        error = assert_invalid(without(document, "epics", 0, field), USER_STORY_EXPORT_SCHEMA)
        assert field in error.message

    @pytest.mark.parametrize("field", ("export_metadata", "epics"))
    def test_a_missing_story_top_level_block_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(without(document, field), USER_STORY_EXPORT_SCHEMA)

    @pytest.mark.parametrize("field", ("epic_count", "story_count"))
    def test_a_stringified_story_count_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["export_metadata", field], "2"), USER_STORY_EXPORT_SCHEMA
        )

    @pytest.mark.parametrize("field", ("priority", "title", "business_value"))
    def test_a_non_string_story_scalar_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["epics", 0, "stories", 0, field], 42),
            USER_STORY_EXPORT_SCHEMA,
        )

    def test_epics_as_an_object_rather_than_an_array_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(replacing(document, ["epics"], {}), USER_STORY_EXPORT_SCHEMA)

    def test_a_string_list_field_holding_a_bare_string_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["epics", 0, "stories", 0, "source"], "SRA-GUARDDUTY-01"),
            USER_STORY_EXPORT_SCHEMA,
        )

    @pytest.mark.parametrize("field", FINDINGS_FILTER_KEYS)
    def test_a_missing_filter_key_is_refused(self, findings_exports, field):
        document, _ = findings_exports
        assert_invalid(
            without(document, "export_metadata", "export_filters", field),
            FINDINGS_EXPORT_SCHEMA,
        )

    @pytest.mark.parametrize("field", ("export_metadata", "findings"))
    def test_a_missing_top_level_block_is_refused(self, findings_exports, field):
        document, _ = findings_exports
        assert_invalid(without(document, field), FINDINGS_EXPORT_SCHEMA)

    def test_a_stringified_count_is_refused(self, findings_exports):
        document, _ = findings_exports
        assert_invalid(
            replacing(document, ["export_metadata", "total_findings"], "2"),
            FINDINGS_EXPORT_SCHEMA,
        )

    def test_findings_as_an_object_rather_than_an_array_is_refused(self, findings_exports):
        document, _ = findings_exports
        assert_invalid(replacing(document, ["findings"], {}), FINDINGS_EXPORT_SCHEMA)

    def test_acceptance_criteria_as_prose_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["epics", 0, "stories", 0, "acceptance_criteria"], "some text"),
            USER_STORY_EXPORT_SCHEMA,
        )

    def test_a_criterion_missing_then_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(
            without(document, "epics", 0, "stories", 0, "acceptance_criteria", 0, "then"),
            USER_STORY_EXPORT_SCHEMA,
        )

    def test_an_epic_with_no_stories_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(replacing(document, ["epics", 0, "stories"], []), USER_STORY_EXPORT_SCHEMA)

    def test_an_epic_missing_its_stories_key_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(without(document, "epics", 0, "stories"), USER_STORY_EXPORT_SCHEMA)

    def test_an_off_taxonomy_severity_is_refused(self, findings_exports):
        document, _ = findings_exports
        assert_invalid(
            replacing(document, ["findings", 0, "severity"], "CRITICAL"),
            FINDINGS_EXPORT_SCHEMA,
        )

    def test_a_malformed_account_id_is_refused(self, findings_exports):
        document, _ = findings_exports
        assert_invalid(
            replacing(document, ["findings", 0, "account_id"], "11111-1111"),
            FINDINGS_EXPORT_SCHEMA,
        )

    def test_an_unexpected_finding_field_is_refused(self, findings_exports):
        document, _ = findings_exports
        # See the note on additionalProperties in FINDINGS_EXPORT_SCHEMA for why this is False.
        mutated = replacing(document, ["findings", 0, "invented_field"], "surprise")
        assert_invalid(mutated, FINDINGS_EXPORT_SCHEMA)

    def test_an_unexpected_story_field_is_refused(self, story_exports):
        document, _ = story_exports
        mutated = replacing(document, ["epics", 0, "stories", 0, "invented_field"], "surprise")
        assert_invalid(mutated, USER_STORY_EXPORT_SCHEMA)

    def test_a_null_exported_at_is_refused(self, findings_exports):
        document, _ = findings_exports
        # assessment_timestamp and first_assessed_at are legitimately null; exported_at never is,
        # since the file was written at a known moment.
        assert_invalid(
            replacing(document, ["export_metadata", "exported_at"], None),
            FINDINGS_EXPORT_SCHEMA,
        )

    @pytest.mark.parametrize("field", ("check_id", "title", "account_name", "first_seen_at"))
    def test_an_empty_finding_identity_field_is_refused(self, findings_exports, field):
        document, _ = findings_exports
        assert_invalid(replacing(document, ["findings", 0, field], ""), FINDINGS_EXPORT_SCHEMA)

    @pytest.mark.parametrize("field", ("story_id", "title"))
    def test_an_empty_story_identity_field_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["epics", 0, "stories", 0, field], ""), USER_STORY_EXPORT_SCHEMA
        )

    @pytest.mark.parametrize("field", ("exported_at", "schema_version"))
    def test_an_empty_story_metadata_field_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["export_metadata", field], ""), USER_STORY_EXPORT_SCHEMA
        )

    def test_a_negative_finding_count_is_refused(self, findings_exports):
        document, _ = findings_exports
        assert_invalid(
            replacing(document, ["export_metadata", "total_findings"], -1),
            FINDINGS_EXPORT_SCHEMA,
        )

    @pytest.mark.parametrize("field", ("epic_count", "story_count"))
    def test_a_negative_story_count_is_refused(self, story_exports, field):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["export_metadata", field], -1), USER_STORY_EXPORT_SCHEMA
        )

    def test_an_off_scheme_export_format_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(
            replacing(document, ["export_metadata", "format"], "xml"), USER_STORY_EXPORT_SCHEMA
        )

    def test_an_unexpected_criterion_key_is_refused(self, story_exports):
        document, _ = story_exports
        assert_invalid(
            replacing(
                document,
                ["epics", 0, "stories", 0, "acceptance_criteria", 0, "invented_field"],
                "surprise",
            ),
            USER_STORY_EXPORT_SCHEMA,
        )


class TestTheSchemaMatchesTheCodesDeclarations:
    """The binding: the schema is written out by hand, so something must tie it to the code.

    These compare each hand-written constant against the declaration it restates, so a change on
    either side fails here, naming which side moved.
    """

    def test_the_findings_csv_columns_match_the_renderer(self):
        assert FINDINGS_CSV_COLUMNS == CSV_COLUMNS

    def test_the_story_csv_columns_match_the_schema_table_and_the_serializer(self):
        # Both sides in one test because _user_story_serializers._CSV_COLUMNS is
        # list(STORY_FIELD_NAMES) today, so as separate tests these are one assertion twice. Kept
        # as two asserts so that if the serializer ever stops deriving from the schema table, the
        # failure still names which of the two moved.
        assert USER_STORY_CSV_COLUMNS == STORY_FIELD_NAMES
        assert list(USER_STORY_CSV_COLUMNS) == _CSV_COLUMNS

    def test_the_findings_required_fields_are_the_dataclass_fields(self):
        # Ordered: the JSON export's key order is asdict's, so the schema's property order is
        # the emitted order.
        assert FINDING_REQUIRED == tuple(f.name for f in fields(Finding))

    def test_the_severity_enum_is_the_registrys_taxonomy(self):
        assert set(SEVERITIES) == VALID_SEVERITIES

    def test_the_status_enum_is_the_records_vocabulary(self):
        assert set(STATUSES) == {STATUS_OPEN, STATUS_RESOLVED}

    def test_the_epic_key_map_matches_export_key(self):
        assert EPIC_FIELD_JSON_KEYS == {
            entry.name: entry.export_key for entry in STORY_FIELDS if entry.epic_level
        }

    def test_the_story_required_fields_are_the_non_epic_schema_fields(self):
        assert STORY_REQUIRED == tuple(entry.name for entry in STORY_FIELDS if not entry.epic_level)

    def test_the_findings_separator_is_the_helpers_default(self):
        assert join_csv_list(["a", "b"]) == f"a{FINDINGS_CSV_LIST_SEPARATOR}b"

    def test_the_story_separator_matches_the_serializer(self):
        assert USER_STORY_CSV_LIST_SEPARATOR == _CSV_LIST_SEPARATOR

    def test_the_bom_matches_the_serializer(self):
        assert UTF8_BOM == _UTF8_BOM
