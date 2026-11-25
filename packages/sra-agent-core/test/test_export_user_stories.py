# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/export/_user_stories — the export_user_stories @tool.

Most tests drive the tool end-to-end against tmp_path (pytest's isolated tmp directory) so the
full I/O path is validated; no mocking is needed since the tool reads/writes the local filesystem
rather than calling AWS APIs. Read-only assertions on a shared plan reuse the module-scoped
sample_json_export / sample_csv_text fixtures (exported once), and TestSerializers unit-tests the
pure serializer transforms directly without any filesystem round-trip.
"""

import csv
import json
import os
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import confirmed, csv_body, system_directory

from sra_agent_core.helpers import local_io, neutralize_csv_formula
from sra_agent_core.helpers.observability import _correlation_id
from sra_agent_core.tools.export import _user_stories, export_user_stories
from sra_agent_core.tools.export._user_story_models import StoryExport
from sra_agent_core.tools.export._user_story_serializers import (
    _CSV_COLUMNS,
    _EPIC_FIELDS,
    group_by_epic,
    render_csv,
)
from sra_agent_core.tools.plan import PLAN_SCHEMA_VERSION

# These tests are about the exported file, its rows, its metadata, its audit-log entry,
# rather than about the confirmation gate, so the approval is stated once here instead of on 39
# call sites. The gate itself lives in test_steering_independence.py and test_gating.py.
export_confirmed = confirmed(export_user_stories)


@pytest.fixture(autouse=True)
def reset_correlation_id():
    """Reset the session correlation id around every test.

    export_user_stories now resolves session_id for its activity-log entry via the correlation
    contextvar, generating one when none is set. Without this reset the first export would leave
    that id in the contextvar for the rest of the pytest session, making a later test's
    "generates its own id" behavior order-dependent. Mirrors the fixture in test_log_activity.
    """
    token = _correlation_id.set(None)
    yield
    _correlation_id.reset(token)


_SAMPLE_PLAN = {
    "schema_version": "1.0",
    "created_at": "2026-07-01T00:00:00+00:00",
    "updated_at": "2026-07-15T10:00:00+00:00",
    "assessment_timestamp": "2026-07-01T09:00:00+00:00",
    "user_stories": [
        {
            "epic_id": "EPIC-1",
            "epic_title": "Centralized Logging",
            "security_capability": "Security assurance",
            "epic_business_value": "Ensure all accounts have audit trails",
            "epic_priority": "P0",
            "story_id": "STORY-1.1",
            "title": "Enable CloudTrail in all accounts",
            "priority": "P0",
            "business_value": "all API activity is recorded",
            "acceptance_criteria": [
                {
                    "given": "org trail does not exist",
                    "when": "deploying",
                    "then": "trail is created",
                }
            ],
            "success_criteria": ["100% of accounts have an active org trail"],
            "technical_requirements": ["Multi-region trail (SRA best practice)"],
            "definition_of_done": ["Trail active in all regions", "Log file validation enabled"],
            "dependencies": ["OU structure must exist"],
        },
        {
            "epic_id": "EPIC-1",
            "epic_title": "Centralized Logging",
            "security_capability": "Security assurance",
            "epic_business_value": "Ensure all accounts have audit trails",
            "epic_priority": "P0",
            "story_id": "STORY-1.2",
            "title": "Configure log delivery to S3",
            "priority": "P1",
            "business_value": "logs are durably stored",
            "acceptance_criteria": [],
            "success_criteria": [],
            "technical_requirements": ["KMS encryption (PCI DSS)"],
            "definition_of_done": ["Bucket exists", "Lifecycle policy set"],
            "dependencies": [],
        },
        {
            "epic_id": "EPIC-2",
            "epic_title": "GuardDuty Enablement",
            "security_capability": "Threat detection",
            "epic_business_value": "Detect threats across org",
            "epic_priority": "P1",
            "story_id": "STORY-2.1",
            "title": "Enable GuardDuty in all accounts",
            "priority": "P1",
            "business_value": "threats are detected automatically",
            "acceptance_criteria": [
                {"given": "GuardDuty disabled", "when": "enabling", "then": "detector created"}
            ],
            "success_criteria": ["All member accounts report findings to the delegated admin"],
            "technical_requirements": ["Delegated admin account"],
            "definition_of_done": ["Detector active in all member accounts"],
            "dependencies": ["Security tooling account designated"],
        },
    ],
}


def _seed_plan(tmp_path: Path, plan: dict = None) -> str:
    """Write a plan to .sra/user-stories.json under tmp_path and return the dir string."""
    sra_dir = tmp_path / ".sra"
    sra_dir.mkdir()
    (sra_dir / "user-stories.json").write_text(json.dumps(plan or _SAMPLE_PLAN))
    return str(tmp_path)


@pytest.fixture(scope="module")
def sample_json_export(tmp_path_factory) -> dict:
    """Export _SAMPLE_PLAN as JSON once for the whole module and return the parsed document.

    Several read-only assertions (grouping, story fields, metadata) previously each re-ran a
    full end-to-end export of the same plan. This exports it a single time; consumers only READ
    the returned dict, so there is no cross-test coupling. Tests that need their own plan or a
    frozen clock still drive export_user_stories directly with tmp_path.
    """
    wd = _seed_plan(tmp_path_factory.mktemp("json_export"))
    result = export_confirmed(export_format="json", working_directory=wd)
    return json.loads((Path(wd) / result["data"]["file_path"]).read_text())


@pytest.fixture(scope="module")
def sample_csv_text(tmp_path_factory) -> str:
    """Export _SAMPLE_PLAN as CSV once for the whole module and return the decoded text.

    Companion to sample_json_export for the CSV read-only assertions. utf-8-sig strips the BOM
    so consumers see clean column text. Byte-level checks (BOM, line terminators) keep their own
    per-test export since they must inspect the raw bytes.
    """
    wd = _seed_plan(tmp_path_factory.mktemp("csv_export"))
    result = export_confirmed(export_format="csv", working_directory=wd)
    return (Path(wd) / result["data"]["file_path"]).read_text(encoding="utf-8-sig")


class TestExportJson:
    """Tests for JSON export path."""

    def test_exports_grouped_by_epic(self, sample_json_export):
        """JSON groups stories under their parent epic with export_metadata."""
        export = sample_json_export
        assert "export_metadata" in export
        assert export["export_metadata"]["story_count"] == 3
        assert export["export_metadata"]["epic_count"] == 2
        assert export["export_metadata"]["assessment_timestamp"] == "2026-07-01T09:00:00+00:00"
        assert len(export["epics"]) == 2
        assert export["epics"][0]["epic_id"] == "EPIC-1"
        assert len(export["epics"][0]["stories"]) == 2
        assert export["epics"][1]["epic_id"] == "EPIC-2"

    def test_hoisted_epic_keys_are_pinned(self, sample_json_export):
        """The epic object's keys are a consumed contract, so they are asserted literally.

        Every epic_-prefixed field drops the prefix on hoisting: under an epic, ``priority`` can
        only mean the epic's. Building the block from the schema table is what keeps a new epic
        field from being dropped from the export, but ``export_key`` falls back to ``name`` -- so
        an entry that omits ``json_key`` renames the exported key rather than losing it, and no
        other test here reads these keys. The set is written out rather than derived from the
        table on purpose: a derived one would follow the rename it exists to catch.
        """
        epic = sample_json_export["epics"][0]

        assert set(epic) == {
            "epic_id",
            "title",
            "security_capability",
            "priority",
            "business_value",
            "stories",
        }
        assert epic["priority"] == "P0"
        # The story-level priority is a separate key in a separate object, which is why hoisting
        # epic_priority to "priority" cannot collide with it: these two vary independently of the
        # epic's, and of each other.
        assert [story["priority"] for story in epic["stories"]] == ["P0", "P1"]

    def test_story_fields_complete(self, sample_json_export):
        """Exported story carries all template fields."""
        story = sample_json_export["epics"][0]["stories"][0]

        assert story["story_id"] == "STORY-1.1"
        assert story["business_value"] == "all API activity is recorded"
        assert story["acceptance_criteria"][0]["given"] == "org trail does not exist"
        assert story["success_criteria"] == ["100% of accounts have an active org trail"]
        assert "Multi-region trail" in story["technical_requirements"][0]
        assert "Trail active" in story["definition_of_done"][0]

    def test_epic_count_matches_emitted_epics_including_empty_id(self, tmp_path):
        """export_metadata.epic_count equals the number of epic groups actually emitted.

        A story with an empty epic_id (e.g. a persisted null coerced to "") still forms its own
        group in the JSON output, so the metadata count must include it rather than filtering it
        out — otherwise the count disagrees with the epics array the customer sees.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {"epic_id": "EPIC-1", "story_id": "S1", "title": "Has epic"},
                {"epic_id": "", "story_id": "S2", "title": "No epic id"},
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        export = json.loads((tmp_path / Path(result["data"]["file_path"]).name).read_text())
        assert export["export_metadata"]["epic_count"] == len(export["epics"])
        assert result["data"]["epic_count"] == len(export["epics"])
        assert len(export["epics"]) == 2

    def test_null_epic_id_groups_under_empty_string(self, tmp_path):
        """A null epic_id coerces to "" via _str_scalar and groups under an empty-id epic.

        Documents the design decision explicitly: group_by_epic keys on the coerced value, so a
        null and a missing epic_id both land in the same "" group rather than crashing.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {"epic_id": None, "story_id": "S1", "title": "Null epic"},
                {"story_id": "S2", "title": "Missing epic"},
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "success"
        export = json.loads((tmp_path / result["data"]["file_path"]).read_text())
        assert len(export["epics"]) == 1
        assert export["epics"][0]["epic_id"] == ""
        assert len(export["epics"][0]["stories"]) == 2

    @pytest.mark.parametrize("micro", [123456, 0])
    def test_all_timestamps_derive_from_one_instant(self, tmp_path, monkeypatch, micro):
        """The filename, export_metadata.exported_at, and the activity-log entry share one instant.

        A single ``now`` is captured per export so the point-in-time filename, the JSON metadata's
        exported_at, and the activity-log timestamp correlate exactly. Both the metadata and the
        log format at microsecond precision, so exported_at must equal the log timestamp string.

        Parametrized over a zero-microsecond instant as well: exported_at and the log timestamp are
        produced by different code paths (isoformat(timespec="microseconds") in the metadata vs
        build_activity_record for the log), and a plain isoformat() drops the fraction when
        microsecond == 0 — so the micro=0 case is what proves they still match rather than
        diverging to ...:01+00:00 vs ...:01.000000+00:00.
        """
        frozen = datetime(2026, 7, 20, 14, 30, 1, micro, tzinfo=timezone.utc)

        class _FrozenDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return frozen

        monkeypatch.setattr(_user_stories, "datetime", _FrozenDatetime)

        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="json", working_directory=wd)

        # Filename uses the colon-free stamp of the frozen instant, including microseconds.
        expected_name = f"sra-user-stories-2026-07-20T14-30-01-{micro:06d}.json"
        assert result["data"]["file_path"] == expected_name

        export = json.loads((tmp_path / result["data"]["file_path"]).read_text())
        exported_at = export["export_metadata"]["exported_at"]
        log_ts = json.loads((tmp_path / ".sra" / "activity-log.jsonl").read_text().strip())[
            "timestamp"
        ]

        # Both are microsecond precision, and they are the SAME string — the correlation invariant.
        assert exported_at == frozen.isoformat(timespec="microseconds")
        assert log_ts == frozen.isoformat(timespec="microseconds")
        assert exported_at == log_ts

    def test_assessment_less_sets_null_timestamp(self, tmp_path):
        """A plan without assessment_timestamp exports null in metadata."""
        plan = {**_SAMPLE_PLAN, "assessment_timestamp": None}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)
        export = json.loads((tmp_path / Path(result["data"]["file_path"]).name).read_text())
        assert export["export_metadata"]["assessment_timestamp"] is None

    def test_corrupt_assessment_timestamp_degrades_to_null(self, tmp_path):
        """A non-string assessment_timestamp degrades to null rather than landing verbatim.

        Every other source field is type-guarded; a corrupt int/list here must not pass through
        into the export metadata unchanged.
        """
        plan = {**_SAMPLE_PLAN, "assessment_timestamp": 42}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)
        export = json.loads((tmp_path / Path(result["data"]["file_path"]).name).read_text())
        assert export["export_metadata"]["assessment_timestamp"] is None


class TestTheDryRunDescribesTheExport:
    """The refusal is what the agent puts to the customer, so it has to state the scope.

    The gate itself is tested in test_steering_independence.py; what needs testing here is this
    tool's summary.
    """

    def test_the_counts_it_would_write_are_named(self, tmp_path):
        wd = _seed_plan(tmp_path)

        message = export_user_stories(export_format="json", working_directory=wd)["message"]

        assert "3 user story(ies) across 2 epic(s)" in message
        assert "JSON" in message

    def test_an_empty_plan_is_never_put_to_the_customer(self, tmp_path):
        """Refused before the gate, so nobody is asked to approve a file with no rows in it.

        Order matters and not only tidiness: a summary offering "an empty plan file", which is what
        this used to say, invites a confirmed retry that then also has nothing to write.
        """
        wd = _seed_plan(tmp_path, {"schema_version": "1.0", "user_stories": []})

        result = export_user_stories(export_format="csv", working_directory=wd)

        assert result["status"] == "error"
        assert "Nothing was written" not in result["message"]
        assert "no user stories are on record" in result["message"]


class TestExportCsv:
    """Tests for CSV export path."""

    def test_csv_one_row_per_story(self, sample_csv_text):
        """CSV has a header + one row per story with epic fields denormalized."""
        lines = csv_body(sample_csv_text).strip().splitlines()
        assert len(lines) == 4  # header + 3 stories
        assert "epic_id" in lines[0]
        assert "STORY-1.1" in lines[1]

    def test_csv_starts_with_utf8_bom(self, tmp_path):
        """The CSV is prefixed with a UTF-8 BOM so Excel on Windows reads non-ASCII correctly."""
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="csv", working_directory=wd)
        raw = (tmp_path / Path(result["data"]["file_path"]).name).read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM

    def test_csv_array_fields_joined(self, sample_csv_text):
        """Array fields (acceptance_criteria, etc.) are joined with '; ' in CSV cells."""
        assert (
            "GIVEN org trail does not exist WHEN deploying THEN trail is created" in sample_csv_text
        )
        assert "Multi-region trail (SRA best practice)" in sample_csv_text

    def test_csv_formula_cells_are_neutralized(self, tmp_path):
        """Cells starting with a spreadsheet formula trigger are prefixed with a quote.

        Story text is customer-derived; a title like '=cmd(...)' must not execute when the CSV
        is opened in Excel/Sheets (CSV injection). A benign leading char is left untouched.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "story_id": "STORY-1.1",
                    "title": '=HYPERLINK("http://evil")',
                    "business_value": "+cmd|calc",
                    "dependencies": ["-2+3", "@SUM(A1)"],
                    "success_criteria": ["normal value"],
                },
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="csv", working_directory=wd)

        rows = list(
            csv.DictReader(
                csv_body(
                    (tmp_path / Path(result["data"]["file_path"]).name).read_text(
                        encoding="utf-8-sig"
                    )
                ).splitlines()
            )
        )
        row = rows[0]
        assert row["title"] == '\'=HYPERLINK("http://evil")'
        assert row["business_value"] == "'+cmd|calc"
        # Each joined list cell is checked as a whole; a leading '-' or '@' triggers the guard.
        assert row["dependencies"].startswith("'-2+3")
        # A benign value is unchanged (no spurious quote).
        assert row["success_criteria"] == "normal value"

    def test_csv_neutralizes_leading_whitespace_and_dde(self, tmp_path):
        """Formula triggers hidden behind leading whitespace, and the DDE( vector, are neutralized.

        Some spreadsheet apps trim leading whitespace before evaluating, so ' =x' would bypass a
        naive startswith; DDE( is a separate Excel injection vector. Both must be quoted.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "story_id": "STORY-1.1",
                    "title": "  =1+1",
                    "business_value": 'DDE("cmd","/c calc","")',
                    "success_criteria": ["benign"],
                }
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="csv", working_directory=wd)
        rows = list(
            csv.DictReader(
                csv_body(
                    (tmp_path / Path(result["data"]["file_path"]).name).read_text(
                        encoding="utf-8-sig"
                    )
                ).splitlines()
            )
        )
        assert rows[0]["title"].startswith("'")  # whitespace-hidden formula quoted
        assert rows[0]["business_value"].startswith("'")  # DDE( quoted
        assert rows[0]["success_criteria"] == "benign"  # benign untouched

    def test_csv_on_disk_has_no_double_carriage_return(self, tmp_path):
        """The written CSV bytes use single line terminators, not \\r\\r\\n.

        csv defaults to '\\r\\n'; write_new_export's text mode would translate the '\\n' again,
        producing '\\r\\r\\n' on Windows and a blank row between every story — defeating the same
        Excel compatibility the BOM serves. Asserted on the raw bytes because read_text()'s
        universal-newline translation hides the doubling.
        """
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="csv", working_directory=wd)
        raw = (tmp_path / Path(result["data"]["file_path"]).name).read_bytes()
        assert b"\r\r" not in raw

    def test_csv_of_an_empty_plan_is_refused_rather_than_header_only(self, tmp_path):
        """Exporting before any plan exists writes nothing at all, header row included.

        A header-only CSV is what this used to produce, and it is worse than an error: it opens
        cleanly in a spreadsheet, so the customer reads a valid file that says their plan is empty
        and has no way to tell that from a plan whose generation was never saved.
        """
        (tmp_path / ".sra").mkdir()
        result = export_confirmed(export_format="csv", working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert list(tmp_path.glob("sra-user-stories-*")) == []


class TestEdgeCases:
    """Tests for edge cases and validation."""

    def test_an_empty_story_list_is_refused_and_says_to_save_the_plan(self, tmp_path):
        """A plan with no stories is not a plan, and the remedy is a step, not a retry."""
        plan = {"schema_version": "1.0", "user_stories": []}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "no user stories are on record" in result["message"]
        assert "save it first" in result["message"]
        assert list(tmp_path.glob("sra-user-stories-*")) == []

    def test_a_missing_plan_file_is_refused_the_same_way(self, tmp_path):
        """A plan generated, never persisted, then exported.

        No file and an empty list are one situation to the customer -- nothing to export -- so
        they get one message, naming the step that was skipped rather than the file that is absent.
        """
        (tmp_path / ".sra").mkdir()
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert "no user stories are on record" in result["message"]
        assert list(tmp_path.glob("sra-user-stories-*")) == []

    def test_a_plan_of_only_malformed_entries_is_called_corrupt_not_missing(self, tmp_path):
        """Telling the agent to save a plan would be wrong when there is one there, unreadable."""
        plan = {"schema_version": "1.0", "user_stories": ["not a story", 42]}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "corrupt" in result["message"]
        assert "2 entr(ies)" in result["message"]

    def test_non_list_user_stories_is_corrupt_error(self, tmp_path):
        """A present-but-non-list user_stories is a corrupt plan, not an empty one.

        Silently resetting it to [] would hand the customer an empty file and a success message
        while their real plan was unreadable, so it returns a distinct corruption validation error
        (not the "no plan generated yet" empty-plan path).
        """
        plan = {"schema_version": "1.0", "user_stories": "corrupted"}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "corrupt" in result["message"]
        assert "must be a list" in result["message"]
        # No file was written for a corrupt plan.
        assert list(tmp_path.glob("sra-user-stories-*")) == []

    def test_non_dict_stories_are_counted_as_skipped(self, tmp_path):
        """Non-object entries in the list are dropped from the export and reported as skipped."""
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {"epic_id": "EPIC-1", "story_id": "STORY-1.1", "title": "Valid"},
                "not a story",
                42,
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "success"
        assert result["data"]["story_count"] == 1
        assert result["data"]["skipped_count"] == 2

    def test_null_and_malformed_list_fields_do_not_crash(self, tmp_path):
        """Null or non-list array fields coerce to empty and non-string items are dropped.

        A persisted null (key present, value None) would break a naive list(get(...)) default,
        so the tool must tolerate it; malformed elements are filtered to keep the export typed.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "story_id": "STORY-1.1",
                    "title": "Enable CloudTrail",
                    "technical_requirements": None,
                    "definition_of_done": "not a list",
                    "dependencies": ["valid dep", 42, None],
                    "acceptance_criteria": None,
                    "success_criteria": None,
                }
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "success"
        story = json.loads((tmp_path / Path(result["data"]["file_path"]).name).read_text())[
            "epics"
        ][0]["stories"][0]
        assert story["technical_requirements"] == []
        assert story["definition_of_done"] == []
        assert story["dependencies"] == ["valid dep"]  # non-string items dropped
        assert story["acceptance_criteria"] == []
        assert story["success_criteria"] == []

    @pytest.mark.parametrize("export_format", ["json", "csv"])
    def test_a_plan_saved_before_capabilities_were_fixed_exports_as_saved(
        self, tmp_path, export_format
    ):
        """A blank or off-list capability is read back as it was written, not refused or mapped.

        The writer refuses both now, but a plan saved before it did is only ever read, and the next
        save replaces it. Refusing to export it would cost the customer the plan over a field.
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "epic_title": "Logging",
                    "security_capability": "Logging and Monitoring",
                    "story_id": "STORY-1.1",
                    "title": "Enable CloudTrail",
                },
                {
                    "epic_id": "EPIC-2",
                    "epic_title": "Detection",
                    "security_capability": "",
                    "story_id": "STORY-2.1",
                    "title": "Enable GuardDuty",
                },
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format=export_format, working_directory=wd)

        assert result["status"] == "success", result
        path = tmp_path / Path(result["data"]["file_path"]).name
        text = path.read_text(encoding="utf-8-sig")
        if export_format == "json":
            exported = [epic["security_capability"] for epic in json.loads(text)["epics"]]
        else:
            rows = csv.DictReader(csv_body(text).splitlines())
            exported = [row["security_capability"] for row in rows]
        assert exported == ["Logging and Monitoring", ""]

    @pytest.mark.parametrize("export_format", ["json", "csv"])
    def test_a_plan_saved_without_control_types_exports_them_empty(self, tmp_path, export_format):
        """A saved story with no control_type key exports it empty."""
        plan = {
            "schema_version": PLAN_SCHEMA_VERSION,
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "epic_title": "Detection",
                    "story_id": "STORY-1.1",
                    "title": "Enable GuardDuty",
                }
            ],
        }
        wd = _seed_plan(tmp_path, plan)

        result = export_confirmed(export_format=export_format, working_directory=wd)

        assert result["status"] == "success", result
        text = (tmp_path / Path(result["data"]["file_path"]).name).read_text(encoding="utf-8-sig")
        if export_format == "json":
            assert json.loads(text)["epics"][0]["stories"][0]["control_type"] == []
        else:
            assert next(csv.DictReader(csv_body(text).splitlines()))["control_type"] == ""

    def test_null_and_wrong_typed_scalars_coerce_to_empty_string(self, tmp_path):
        """Null OR wrong-typed scalars coerce to '' rather than crashing on the CSV path.

        Exercises CSV specifically: the formula-injection guard calls .startswith on every cell.
        _str_scalar guards the *type*, not just None — so a persisted null (title=None), an int
        (title=42), and a list (priority=["P0"]) all become "". The int/list cases are the ones
        that would regress to an AttributeError if _str_scalar were ever reverted to ``or ""``
        (which only replaces falsy values and lets a truthy non-string through).
        """
        plan = {
            "schema_version": "1.0",
            "user_stories": [
                {
                    "epic_id": "EPIC-1",
                    "story_id": "STORY-1.1",
                    "title": 42,
                    "priority": ["P0"],
                    "business_value": None,
                    "acceptance_criteria": [
                        {"given": None, "when": None, "then": None},
                    ],
                }
            ],
        }
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="csv", working_directory=wd)

        assert result["status"] == "success"
        rows = list(
            csv.DictReader(
                csv_body(
                    (tmp_path / Path(result["data"]["file_path"]).name).read_text(
                        encoding="utf-8-sig"
                    )
                ).splitlines()
            )
        )
        assert rows[0]["title"] == ""  # int coerced, not "42"
        assert rows[0]["priority"] == ""  # list coerced, not "['P0']"
        assert rows[0]["business_value"] == ""  # None coerced
        # A null given/when/then renders as empty rather than the literal "None".
        assert rows[0]["acceptance_criteria"] == "GIVEN  WHEN  THEN "

    def test_unsupported_schema_version_is_error(self, tmp_path):
        """A plan whose schema_version differ from the supported one fails clearly, not silently."""
        plan = {"schema_version": "2.0", "user_stories": []}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Unsupported plan schema version \x022.0\x03" in result["message"]

    def test_two_exports_same_second_do_not_collide(self, tmp_path, monkeypatch):
        """Two exports frozen to the same second produce distinct files (microsecond in name).

        Second-granularity filenames would resolve to one path; microsecond precision keeps the
        ordinary case one-file-per-export, so neither export needs a suffix to survive. What
        happens when even the microsecond matches is the test below.
        """
        wd = _seed_plan(tmp_path)
        base = datetime(2026, 7, 20, 14, 30, 1, tzinfo=timezone.utc)

        # Each export takes a stamp for its dry run and another for the confirmed write.
        first, second = base.replace(microsecond=111111), base.replace(microsecond=222222)
        stamps = iter([first, first, second, second])

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                return next(stamps)

        monkeypatch.setattr(_user_stories, "datetime", _Frozen)
        r1 = export_confirmed(export_format="json", working_directory=wd)
        r2 = export_confirmed(export_format="json", working_directory=wd)
        assert r1["data"]["file_path"] != r2["data"]["file_path"]
        assert (tmp_path / r1["data"]["file_path"]).exists()
        assert (tmp_path / r2["data"]["file_path"]).exists()

    def test_two_exports_at_the_same_microsecond_both_survive(self, tmp_path, monkeypatch):
        """The stamp makes a collision unlikely; the writer is what makes it survivable.

        The test above hands the two calls different microseconds, so it pins the naming and not
        the loss case. This one removes that difference: both calls ask for one filename, and the
        O_EXCL create is the only thing standing between the second export and the first one's
        contents. An export is customer-owned and unprotected, so replacing one is unrecoverable
        — and with both calls returning success, nothing downstream could tell it had happened.
        """
        wd = _seed_plan(tmp_path)
        frozen = datetime(2026, 7, 20, 14, 30, 1, 500000, tzinfo=timezone.utc)

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                return frozen

        monkeypatch.setattr(_user_stories, "datetime", _Frozen)
        first = export_confirmed(export_format="json", working_directory=wd)
        second = export_confirmed(export_format="json", working_directory=wd)

        stem = "sra-user-stories-2026-07-20T14-30-01-500000"
        assert first["data"]["file_path"] == f"{stem}.json"
        assert second["data"]["file_path"] == f"{stem}-2.json"
        assert len(list(tmp_path.glob("sra-user-stories-*.json"))) == 2

    def test_invalid_format_is_validation_error(self, tmp_path):
        """An unsupported format returns a structured validation error."""
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="xml", working_directory=wd)
        assert result["status"] == "error"
        assert result["error_type"] == "validation"

    def test_format_is_normalized_before_validation(self, tmp_path):
        """format is stripped and lowercased, so LLM-ish values like ' JSON ' are accepted."""
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="  JSON  ", working_directory=wd)
        assert result["status"] == "success"
        assert result["data"]["format"] == "json"

    def test_empty_working_directory_defaults_to_cwd(self, tmp_path, monkeypatch):
        """The documented default: an empty working_directory resolves to the current directory.

        This is what the agent passes when it doesn't know the project dir, so it must resolve to
        CWD (and land inside the allowlist) rather than erroring.
        """
        monkeypatch.chdir(tmp_path)
        _seed_plan(tmp_path)
        result = export_confirmed(export_format="json", working_directory="")
        assert result["status"] == "success"
        # working_directory resolves to the CWD; file_path is relative and resolves under it.
        assert result["data"]["working_directory"] == str(tmp_path.resolve())
        assert (tmp_path / result["data"]["file_path"]).exists()

    def test_restricted_path_blocked(self):
        """A system path is rejected by the shared resolver's allowlist/denylist."""
        result = export_confirmed(export_format="json", working_directory=system_directory())
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        # _context_io.resolve_working_dir rejects it as outside allowed roots / a blocked path.
        assert "allowed roots" in result["message"] or "blocked" in result["message"]

    def test_nonexistent_directory_is_error(self, tmp_path):
        """A working_directory that doesn't exist is a validation error."""
        result = export_confirmed(export_format="json", working_directory=str(tmp_path / "nope"))
        assert result["status"] == "error"
        assert "does not exist" in result["message"]


class TestFileErrors:
    """Tests for .sra/user-stories.json read/write errors surfaced as structured errors."""

    def test_invalid_json_is_error(self, tmp_path):
        """A malformed JSON file returns a validation error, not a crash."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "user-stories.json").write_text("{not valid json!")
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "Invalid JSON" in result["message"]

    def test_non_dict_toplevel_is_error(self, tmp_path):
        """A JSON file whose top-level is a list (not object) is a validation error."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "user-stories.json").write_text('[{"story_id": "x"}]')
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "Invalid structure" in result["message"]

    def test_oversized_file_is_error(self, tmp_path, monkeypatch):
        """A file exceeding the size cap is a validation error, not an OOM."""
        monkeypatch.setattr(local_io, "MAX_JSON_FILE_SIZE_BYTES", 10)
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "user-stories.json").write_text('{"user_stories": [' + " " * 50 + "]}")
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "exceeds" in result["message"]

    def test_non_utf8_file_is_error(self, tmp_path):
        """A non-UTF-8 plan surfaces a decode validation error through the tool, not a crash.

        Driven through export_user_stories (not load_json_safe directly) so it verifies the tool
        actually surfaces the decode error to the caller as a structured error.
        """
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "user-stories.json").write_bytes(b"\xff\xfe not utf-8")
        result = export_confirmed(export_format="json", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "UTF-8" in result["message"]

    def test_export_file_write_failure_is_unexpected_error(self, tmp_path, monkeypatch):
        """A failed write surfaces as a structured unexpected error, not a crash.

        write_new_export raises rather than returning an error string, so the tool has to catch to
        keep its envelope contract; an uncaught OSError would leave the @tool as a traceback, which
        nothing calling this contract handles.
        """
        wd = _seed_plan(tmp_path)

        def _full_disk(*args, **kwargs):
            raise OSError("No space left on device")

        monkeypatch.setattr(_user_stories, "write_new_export", _full_disk)
        result = export_confirmed(export_format="json", working_directory=wd)
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot write" in result["message"]
        assert "No space left on device" in result["message"]

    def test_a_story_field_that_cannot_be_encoded_is_reported_not_raised(self, tmp_path):
        """A lone surrogate — a truncated emoji in model output — reaches the write verbatim.

        UnicodeEncodeError is a ValueError, not an OSError, so a writer catching only OSError lets
        it escape the tool as a traceback. Driven through the real writer rather than a patch,
        since the point is which exception the write actually raises.

        CSV rather than JSON: the JSON renderer escapes the surrogate to ASCII, which encodes
        fine, so the format decides whether this branch is reachable. Nothing is left behind
        either — a 0-byte export a customer could mistake for a real one is worse than none.
        """
        plan = json.loads(json.dumps(_SAMPLE_PLAN))
        plan["user_stories"][0]["title"] = "Enable CloudTrail \ud800 truncated"
        wd = _seed_plan(tmp_path, plan)

        result = export_confirmed(export_format="csv", working_directory=wd)

        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot write" in result["message"]
        assert not list(tmp_path.glob("sra-user-stories-*.csv"))

    def test_export_path_symlink_outside_project_is_refused(self, tmp_path, monkeypatch):
        """A symlink preplanted at the export filename that resolves outside the project is refused.

        The filename is timestamp-predictable; a symlink pointing outside working_dir must not let
        the write escape. The tool re-validates the resolved target stays under working_dir.
        """
        _seed_plan(tmp_path)
        outside = tmp_path.parent / "outside"
        outside.mkdir()
        # Freeze the stamp so we know the exact export filename, then plant a symlink there.
        frozen = datetime(2026, 7, 20, 14, 30, 1, 500000, tzinfo=timezone.utc)

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                return frozen

        monkeypatch.setattr(_user_stories, "datetime", _Frozen)
        name = "sra-user-stories-2026-07-20T14-30-01-500000.json"
        (tmp_path / name).symlink_to(outside / "escaped.json")

        result = export_confirmed(export_format="json", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "outside the project" in result["message"]
        assert not (outside / "escaped.json").exists()  # nothing written through the symlink

    def test_export_is_read_only_wrt_sra(self, tmp_path):
        """The export never rewrites .sra/user-stories.json (State Protection: no unprompted write).

        The plan file must be byte-identical after an export, and its updated_at must not be
        touched — load_sra_context surfaces updated_at as "when the plan last changed", so an
        export refreshing it would tell the customer their plan changed when it did not.
        """
        wd = _seed_plan(tmp_path)
        before = (tmp_path / ".sra" / "user-stories.json").read_bytes()
        export_confirmed(export_format="json", working_directory=wd)
        after = (tmp_path / ".sra" / "user-stories.json").read_bytes()
        assert after == before

    def test_missing_schema_version_defaults_in_metadata(self, tmp_path):
        """A plan lacking schema_version stamps the shared default into export metadata.

        The default comes from the plan package's PLAN_SCHEMA_VERSION -- the version the writer
        stamps -- so the value this export reports cannot drift from what is actually being saved.
        """
        plan = {"user_stories": [{"epic_id": "EPIC-1", "story_id": "S1", "title": "T"}]}
        wd = _seed_plan(tmp_path, plan)
        result = export_confirmed(export_format="json", working_directory=wd)

        export = json.loads((tmp_path / result["data"]["file_path"]).read_text())
        # Assert against the shared constant, not a literal, so a version bump doesn't fail here
        # for the wrong reason.
        assert export["export_metadata"]["schema_version"] == PLAN_SCHEMA_VERSION


class TestActivityLog:
    """Tests that each export is recorded in .sra/activity-log.jsonl."""

    def _read_log(self, tmp_path: Path) -> list:
        """Parse the activity-log JSONL into a list of entries."""
        path = tmp_path / ".sra" / "activity-log.jsonl"
        lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
        return [json.loads(ln) for ln in lines]

    def test_export_appends_activity_entry(self, tmp_path):
        """A successful export writes one JSONL entry carrying the canonical keys plus
        export-specific counts.

        The entry is built by the shared build_activity_record, so it carries the full ten-key
        schema — including session_id, which this writer previously omitted — identical to what
        log_activity writes. The log records the ABSOLUTE path (server-side, resolvable across
        CWDs) while the response returns the relative path — so they intentionally differ.
        """
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="json", working_directory=wd)

        entries = self._read_log(tmp_path)
        assert len(entries) == 1
        entry = entries[0]
        # The ten canonical record keys are all present (session_id is the one that used to be
        # missing), so a consumer reading the shared schema does not break on an export line.
        canonical = {
            "timestamp",
            "event_type",
            "session_id",
            "summary",
            "tool_name",
            "tool_inputs",
            "tool_result_summary",
            "workflow",
            "account_id",
            "error",
        }
        assert canonical <= entry.keys()
        assert entry["event_type"] == "export"
        assert entry["tool_name"] == "export_user_stories"
        # session_id is resolved from the session correlation id, and set here since the reset
        # fixture leaves it None going in — so the logged id equals the now-current session id
        # (proving export established it, not that a stale one leaked in).
        from sra_agent_core.helpers.observability import get_correlation_id

        assert entry["session_id"] == get_correlation_id()
        assert entry["session_id"]  # non-empty
        assert entry["summary"] == result["data"]["message"]
        assert entry["format"] == "json"
        assert entry["story_count"] == 3
        assert entry["epic_count"] == 2
        assert entry["skipped_count"] == 0
        # Log path is absolute (server-side); response path is relative (no FS-structure leak).
        # isabs rather than startswith("/"): on Windows an absolute path starts with a drive.
        assert os.path.isabs(entry["file_path"])
        assert entry["file_path"].endswith(result["data"]["file_path"])
        assert "/" not in result["data"]["file_path"]  # response path is a bare relative name
        assert "timestamp" in entry

    def test_log_appends_not_overwrites(self, tmp_path):
        """A second export appends a second line rather than replacing the first."""
        wd = _seed_plan(tmp_path)
        export_confirmed(export_format="json", working_directory=wd)
        export_confirmed(export_format="csv", working_directory=wd)

        entries = self._read_log(tmp_path)
        assert len(entries) == 2
        assert [e["format"] for e in entries] == ["json", "csv"]

    def test_activity_log_failure_does_not_fail_the_export(self, tmp_path, monkeypatch, caplog):
        """A failed activity-log append is logged and swallowed; the export still succeeds.

        The audit trail is best-effort, not the deliverable. append_jsonl_line returns an error
        string on failure (read-only .sra, full disk); the tool logs it and still returns success
        so the customer keeps the file they already have.
        """
        wd = _seed_plan(tmp_path)
        monkeypatch.setattr(_user_stories, "append_jsonl_line", lambda *a, **k: "read-only fs")
        result = export_confirmed(export_format="json", working_directory=wd)

        assert result["status"] == "success"
        assert (tmp_path / result["data"]["file_path"]).exists()  # customer still got the file
        assert "Could not append to the activity log" in caplog.text
        # The failure is surfaced to the customer as a non-fatal warning, not just logged.
        assert result["data"]["warnings"]
        assert "activity log could not be updated" in result["data"]["warnings"][0]

    def test_no_warnings_on_clean_export(self, tmp_path):
        """A fully successful export carries no warnings field."""
        wd = _seed_plan(tmp_path)
        result = export_confirmed(export_format="json", working_directory=wd)
        assert "warnings" not in result["data"]


class TestSerializers:
    """Direct unit tests for the pure serializer transforms (no filesystem round-trip).

    These exercise grouping, CSV rendering, and cell sanitization as plain functions, which is
    the design intent of the _user_story_serializers module and keeps the end-to-end tests from
    being the only path that reaches CSV-injection and grouping logic.
    """

    @staticmethod
    def _story(**overrides) -> StoryExport:
        """Build a StoryExport from a persisted-style dict, applying overrides."""
        base = {"epic_id": "E1", "story_id": "S1", "title": "T"}
        base.update(overrides)
        return StoryExport.from_persisted(base)

    def test_group_by_epic_preserves_first_seen_order(self):
        groups = group_by_epic([self._story(epic_id="E2"), self._story(epic_id="E1")])
        assert list(groups) == ["E2", "E1"]

    def test_group_by_epic_groups_same_epic(self):
        groups = group_by_epic(
            [self._story(epic_id="E1", story_id="A"), self._story(epic_id="E1", story_id="B")]
        )
        assert list(groups) == ["E1"]
        assert len(groups["E1"]) == 2

    def test_render_csv_empty_has_header_only(self):
        """The header is the schema table's order, first field to last, and nothing else.

        Asserted against the table rather than against a literal last column: the header used to
        end at "dependencies", and adding ``source`` to the plan is exactly the change this should
        follow rather than fail on.
        """
        lines = csv_body(render_csv([]).lstrip("\ufeff")).strip().splitlines()
        assert len(lines) == 1
        assert lines[0].lstrip("﻿") == ",".join(_CSV_COLUMNS)

    def test_sanitize_leading_whitespace_char_triggers(self):
        """A cell literally starting with a tab or CR is quoted, not stripped-then-missed.

        lstrip() would remove the tab/CR, so these must be caught on the raw value — the branch
        that was dead when the check only looked at the lstripped value.
        """
        assert neutralize_csv_formula("\tbenign").startswith("'")
        assert neutralize_csv_formula("\rbenign").startswith("'")

    def test_sanitize_visible_and_dde_and_whitespace_hidden(self):
        assert neutralize_csv_formula("=cmd()").startswith("'")
        assert neutralize_csv_formula("  =cmd()").startswith("'")  # hidden behind spaces
        assert neutralize_csv_formula('DDE("cmd","/c calc","")').startswith("'")
        assert neutralize_csv_formula('dde("x")').startswith("'")  # case-insensitive
        assert neutralize_csv_formula("|cmd'!A0").startswith("'")  # LibreOffice DDE pipe vector
        assert neutralize_csv_formula("  |cmd'!A0").startswith("'")  # whitespace-hidden pipe

    def test_sanitize_leaves_benign_unchanged(self):
        assert neutralize_csv_formula("normal value") == "normal value"
        assert neutralize_csv_formula("") == ""

    def test_csv_columns_cover_every_story_field(self):
        """Every StoryExport field is a CSV column, so a new field can't silently miss the CSV.

        Sets, not sequences: the CSV order deliberately differs from the dataclass declaration
        (epic_priority precedes epic_business_value in the CSV).
        """
        assert set(_CSV_COLUMNS) == {f.name for f in fields(StoryExport)}

    def test_epic_fields_are_valid_story_fields(self):
        """_EPIC_FIELDS (excluded from per-story JSON) must all be real StoryExport fields.

        _EPIC_FIELDS is a hand-maintained subset used to hoist epic-identity fields out of the
        per-story JSON object. If a name here ever drifts from the dataclass, the exclusion would
        silently no-op and the field would leak into every story; this turns that into a failure.
        """
        assert set(_EPIC_FIELDS) <= {f.name for f in fields(StoryExport)}


class TestTheExportDestination:
    """The gate names the real directory, and agent-configuration directories are refused."""

    def test_the_dry_run_names_the_resolved_directory(self, tmp_path):
        wd = _seed_plan(tmp_path)
        message = export_user_stories(export_format="json", working_directory=wd)["message"]
        assert str(Path(wd).resolve()) in message

    def test_an_agent_configuration_directory_is_refused(self, tmp_path):
        steering = tmp_path / ".claude" / "commands"
        steering.mkdir(parents=True)
        result = confirmed(export_user_stories)(
            export_format="json", working_directory=str(steering)
        )
        assert result["status"] == "error" and ".claude" in result["message"]
        assert list(steering.iterdir()) == []
