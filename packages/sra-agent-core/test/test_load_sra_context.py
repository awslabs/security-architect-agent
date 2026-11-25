# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for reading and validating the .sra/ files in tools/load_sra_context.py.

Covers loading context.json/findings.json/user-stories.json, the validation and path guards,
and _build_list_metadata. Interview-field detection and workflow filtering live in
test_load_sra_context_interview.py.

The sra_dir fixture comes from conftest.py.
"""

import json
import os
from unittest.mock import patch

import pytest
from conftest import system_directory, unreadable

from sra_agent_core.helpers import MAX_JSON_FILE_SIZE_BYTES
from sra_agent_core.tools.load_sra_context import (
    _build_list_metadata,
    load_sra_context,
)


class TestLoadSessionContextSuccess:
    """Tests for successful session context loading."""

    def test_returns_empty_context_when_no_files_exist(self, tmp_path):
        result = load_sra_context(working_directory=str(tmp_path))

        assert result["status"] == "success"
        data = result["data"]
        assert data["schema_version"] == "1.0"
        assert data["created_at"] is None
        assert data["updated_at"] is None
        assert data["interview_answers"] == {}
        assert data["organization"] == {}
        assert data["findings_metadata"] is None
        assert data["stories_metadata"] is None
        assert data["interview_complete"] is False
        assert len(data["missing_fields"]) == 9
        assert "loaded_at" in data

    def test_an_empty_json_object_loads_as_the_default_context(self, sra_dir):
        # The version check skips a falsy schema_version, so {} loads with the same defaults as
        # no file at all.
        (sra_dir / "context.json").write_text("{}")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        data = result["data"]
        assert data["schema_version"] == "1.0"
        assert data["created_at"] is None
        assert data["updated_at"] is None
        assert data["interview_answers"] == {}
        assert data["organization"] == {}
        assert len(data["missing_fields"]) == 9

    def test_returns_empty_context_when_sra_dir_exists_but_files_missing(self, sra_dir):
        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        data = result["data"]
        assert data["schema_version"] == "1.0"
        assert data["findings_metadata"] is None
        assert data["stories_metadata"] is None

    def test_loads_context_json(self, sra_dir):
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "compliance_frameworks": ["SOC 2"],
                "approved_regions": ["us-east-1"],
            },
            "organization": {
                "security_tooling_account_id": "123456789012",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        data = result["data"]
        assert data["interview_answers"] == context_data["interview_answers"]
        assert data["organization"] == context_data["organization"]
        assert data["schema_version"] == "1.0"
        assert data["created_at"] == "2026-07-01T10:00:00Z"
        assert data["updated_at"] == "2026-07-05T14:30:00Z"

    def test_loads_findings_metadata(self, sra_dir):
        findings_data = {
            "updated_at": "2026-07-05T12:00:00Z",
            "findings": [
                {"id": "f1", "severity": "HIGH"},
                {"id": "f2", "severity": "MEDIUM"},
                {"id": "f3", "severity": "LOW"},
            ],
        }
        (sra_dir / "findings.json").write_text(json.dumps(findings_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        metadata = result["data"]["findings_metadata"]
        assert metadata["count"] == 3
        assert metadata["updated_at"] == "2026-07-05T12:00:00Z"

    def test_loads_user_stories_metadata(self, sra_dir):
        """Both figures a plan is described by: how many stories, and across how many epics.

        The epic count is here and not only in the export because the greeting and the exported
        file are read by the same customer -- "11 stories" at the start of a session and "3 epics"
        at the end of it are the same plan, and have to be reported as one.
        """
        stories_data = {
            "updated_at": "2026-07-04T09:00:00Z",
            "user_stories": [
                {"epic_id": "EPIC-1", "story_id": "us1", "title": "Story 1"},
                {"epic_id": "EPIC-1", "story_id": "us2", "title": "Story 2"},
                {"epic_id": "EPIC-2", "story_id": "us3", "title": "Story 3"},
            ],
        }
        (sra_dir / "user-stories.json").write_text(json.dumps(stories_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        metadata = result["data"]["stories_metadata"]
        assert metadata["count"] == 3
        assert metadata["epic_count"] == 2
        assert metadata["updated_at"] == "2026-07-04T09:00:00Z"

    def test_loads_all_files_together(self, sra_dir):
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
        }
        findings_data = {"updated_at": "2026-07-05T12:00:00Z", "findings": [{"id": "f1"}]}
        stories_data = {
            "updated_at": "2026-07-04T09:00:00Z",
            "user_stories": [{"id": "us1"}, {"id": "us2"}],
        }

        (sra_dir / "context.json").write_text(json.dumps(context_data))
        (sra_dir / "findings.json").write_text(json.dumps(findings_data))
        (sra_dir / "user-stories.json").write_text(json.dumps(stories_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        data = result["data"]
        assert data["schema_version"] == "1.0"
        assert data["created_at"] == "2026-07-01T10:00:00Z"
        assert data["updated_at"] == "2026-07-05T14:30:00Z"
        assert data["findings_metadata"]["count"] == 1
        assert data["stories_metadata"]["count"] == 2
        assert "loaded_at" in data

    def test_defaults_to_cwd_when_no_directory_specified(self, sra_dir):
        with patch("os.getcwd", return_value=str(sra_dir.parent)):
            result = load_sra_context(working_directory="")

        assert result["status"] == "success"

    def test_strips_whitespace_from_working_directory(self, sra_dir):
        padded_path = f"  {sra_dir.parent}  "
        result = load_sra_context(working_directory=padded_path)

        assert result["status"] == "success"

    def test_a_whitespace_only_directory_defaults_to_cwd(self, sra_dir):
        with patch("os.getcwd", return_value=str(sra_dir.parent)):
            result = load_sra_context(working_directory="   ")

        assert result["status"] == "success"

    def test_handles_empty_findings_list(self, sra_dir):
        findings_data = {"updated_at": "2026-07-05T12:00:00Z", "findings": []}
        (sra_dir / "findings.json").write_text(json.dumps(findings_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["findings_metadata"]["count"] == 0

    def test_handles_empty_stories_list(self, sra_dir):
        stories_data = {"updated_at": "2026-07-04T09:00:00Z", "user_stories": []}
        (sra_dir / "user-stories.json").write_text(json.dumps(stories_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["stories_metadata"]["count"] == 0

    def test_counts_only_open_findings(self, sra_dir):
        """The count drives "I see N existing findings", so a fixed gap must not appear.

        findings.json is an assessment history: a resolved row stays in it, and counting it
        would open the session by offering to work on gaps the customer has already closed.
        """
        findings_data = {
            "updated_at": "2026-07-05T12:00:00Z",
            "findings": [
                {"check_id": "SRA-CONFIG-01", "status": "open"},
                {"check_id": "SRA-CONFIG-02", "status": "resolved"},
                {"check_id": "SRA-CONFIG-03", "status": "resolved"},
                # No status: a hand-edited row, read as open, since a gap is recorded open.
                {"check_id": "SRA-CONFIG-04"},
            ],
        }
        (sra_dir / "findings.json").write_text(json.dumps(findings_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["findings_metadata"]["count"] == 2

    def test_handles_findings_without_updated_at(self, sra_dir):
        findings_data = {"findings": [{"id": "f1"}]}
        (sra_dir / "findings.json").write_text(json.dumps(findings_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["findings_metadata"]["count"] == 1
        assert result["data"]["findings_metadata"]["updated_at"] is None

    def test_handles_stories_without_updated_at(self, sra_dir):
        stories_data = {"user_stories": [{"id": "us1"}]}
        (sra_dir / "user-stories.json").write_text(json.dumps(stories_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["stories_metadata"]["count"] == 1
        assert result["data"]["stories_metadata"]["updated_at"] is None


class TestLoadSessionContextDoesNotCreateFiles:
    """Verify the tool does not create any files on read."""

    def test_does_not_create_sra_dir(self, tmp_path):
        load_sra_context(working_directory=str(tmp_path))

        assert not (tmp_path / ".sra").exists()

    def test_does_not_create_context_file(self, sra_dir):
        load_sra_context(working_directory=str(sra_dir.parent))

        assert not (sra_dir / "context.json").exists()

    def test_does_not_create_findings_file(self, sra_dir):
        load_sra_context(working_directory=str(sra_dir.parent))

        assert not (sra_dir / "findings.json").exists()

    def test_does_not_create_stories_file(self, sra_dir):
        load_sra_context(working_directory=str(sra_dir.parent))

        assert not (sra_dir / "user-stories.json").exists()


class TestLoadSessionContextValidationErrors:
    """Tests for validation error handling."""

    def test_invalid_directory_returns_error(self):
        result = load_sra_context(working_directory="/nonexistent/path/xyz")

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "does not exist" in result["message"]

    def test_invalid_context_json_returns_error(self, sra_dir):
        (sra_dir / "context.json").write_text("not valid json {{{")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid JSON" in result["message"]
        assert "context.json" in result["message"]

    @pytest.mark.parametrize("content", ["", "   \n"], ids=["zero-byte", "whitespace"])
    def test_a_file_with_no_json_in_it_is_a_validation_error(self, sra_dir, content):
        # A zero-byte file fails json.loads, so it is a validation error and not an empty context.
        (sra_dir / "context.json").write_text(content)

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid JSON" in result["message"]

    def test_invalid_findings_json_returns_error(self, sra_dir):
        (sra_dir / "findings.json").write_text("[broken")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid JSON" in result["message"]
        assert "findings.json" in result["message"]

    def test_invalid_stories_json_returns_error(self, sra_dir):
        (sra_dir / "user-stories.json").write_text("{invalid:")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid JSON" in result["message"]
        assert "user-stories.json" in result["message"]

    def test_unreadable_context_file_returns_error(self, sra_dir):
        context_path = sra_dir / "context.json"
        context_path.write_text("{}")

        with unreadable(context_path):
            result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Cannot read" in result["message"]

    def test_unreadable_findings_file_returns_error(self, sra_dir):
        # context.json must be valid so we reach findings.json
        (sra_dir / "context.json").write_text("{}")
        findings_path = sra_dir / "findings.json"
        findings_path.write_text("{}")

        with unreadable(findings_path):
            result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Cannot read" in result["message"]
        assert "findings.json" in result["message"]

    def test_unreadable_stories_file_returns_error(self, sra_dir):
        # context.json and findings.json must be valid so we reach user-stories.json
        (sra_dir / "context.json").write_text("{}")
        (sra_dir / "findings.json").write_text('{"findings": []}')
        stories_path = sra_dir / "user-stories.json"
        stories_path.write_text("{}")

        with unreadable(stories_path):
            result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Cannot read" in result["message"]
        assert "user-stories.json" in result["message"]

    def test_non_dict_context_json_returns_error(self, sra_dir):
        (sra_dir / "context.json").write_text("[1, 2, 3]")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid structure" in result["message"]
        assert "context.json" in result["message"]

    def test_non_dict_findings_json_returns_error(self, sra_dir):
        (sra_dir / "findings.json").write_text('"just a string"')

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid structure" in result["message"]
        assert "findings.json" in result["message"]

    def test_non_dict_stories_json_returns_error(self, sra_dir):
        (sra_dir / "user-stories.json").write_text("42")

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Invalid structure" in result["message"]
        assert "user-stories.json" in result["message"]


class TestPathValidation:
    """Tests for path traversal protection."""

    def test_resolves_symlinks(self, tmp_path):
        """Symlinked directories are resolved before access."""
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        sra = real_dir / ".sra"
        sra.mkdir()
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra / "context.json").write_text(json.dumps(context_data))

        link = tmp_path / "link"
        link.symlink_to(real_dir)

        result = load_sra_context(working_directory=str(link))
        assert result["status"] == "success"

    def test_blocked_etc_path(self):
        """An operating-system directory is rejected: /etc, or %SYSTEMROOT% on Windows."""
        result = load_sra_context(working_directory=system_directory())
        assert result["status"] == "error"
        assert (
            "blocked system path" in result["message"]
            or "outside allowed roots" in result["message"]
        )

    def test_blocked_var_path(self):
        """A second system directory: /var, or %SYSTEMROOT%\\System32 on Windows."""
        var = os.path.join(system_directory(), "System32") if os.name == "nt" else "/var"
        result = load_sra_context(working_directory=var)
        assert result["status"] == "error"
        assert (
            "blocked system path" in result["message"]
            or "outside allowed roots" in result["message"]
        )


class TestSchemaVersionValidation:
    """Tests for schema version checking."""

    def test_supported_schema_version_passes(self, sra_dir):
        """Schema version 1.0 is accepted."""
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert result["status"] == "success"

    def test_unsupported_schema_version_returns_error(self, sra_dir):
        """Schema version 2.0 is rejected with a clear error."""
        context_data = {"schema_version": "2.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert result["status"] == "error"
        assert "schema_version" in result["message"]
        assert "2.0" in result["message"]

    def test_missing_schema_version_passes(self, sra_dir):
        """A context.json with no schema_version is accepted rather than refused."""
        context_data = {"created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert result["status"] == "success"


class TestFileSizeLimit:
    """Tests for the read_json_file size guard, reached through load_sra_context."""

    def test_oversized_file_returns_error(self, sra_dir):
        """Files exceeding the size limit are rejected."""
        large_content = '{"data": "' + "x" * (MAX_JSON_FILE_SIZE_BYTES + 1) + '"}'
        (sra_dir / "context.json").write_text(large_content)

        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert result["status"] == "error"
        assert "byte limit" in result["message"]


class TestSlimResponse:
    """Tests that load_sra_context returns only actionable fields, not raw context."""

    def test_extra_keys_not_returned(self, sra_dir):
        """Unknown/extra keys in context.json are excluded from the response."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {"approved_regions": ["us-east-1"]},
            "organization": {},
            "custom_data": {"large_blob": "x" * 10000},
            "notes": "this should not appear in the response",
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        data = result["data"]
        assert "custom_data" not in data
        assert "notes" not in data
        assert "context" not in data

    def test_response_has_no_context_key(self, sra_dir):
        """The response no longer wraps everything under a 'context' key."""
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert "context" not in result["data"]

    def test_response_contains_only_expected_keys(self, sra_dir):
        """The response data contains exactly the expected slim set of keys."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {"approved_regions": ["us-east-1"]},
            "organization": {"security_tooling_account_id": "111111111111"},
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        expected_keys = {
            "interview_answers",
            "organization",
            "schema_version",
            "created_at",
            "updated_at",
            "interview_complete",
            "missing_fields",
            "next_question",
            "interview_guidance",
            "findings_metadata",
            "stories_metadata",
            "next_actions",
            "loaded_at",
        }
        assert set(result["data"].keys()) == expected_keys

    def test_interview_answers_returned_directly(self, sra_dir):
        """interview_answers are returned as a top-level key, not nested under context."""
        context_data = {
            "schema_version": "1.0",
            "interview_answers": {
                "compliance_frameworks": ["PCI DSS", "SOC 2"],
                "iac_methodology": ["Terraform"],
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["data"]["interview_answers"] == context_data["interview_answers"]

    def test_organization_returned_directly(self, sra_dir):
        """organization is returned as a top-level key, not nested under context."""
        context_data = {
            "schema_version": "1.0",
            "organization": {
                "security_tooling_account_id": "123456789012",
                "log_archive_account_id": "444455556666",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["data"]["organization"] == context_data["organization"]

    def test_empty_interview_answers_returns_empty_dict(self, tmp_path):
        """When no context.json exists, interview_answers defaults to empty dict."""
        result = load_sra_context(working_directory=str(tmp_path))

        assert result["data"]["interview_answers"] == {}

    def test_empty_organization_returns_empty_dict(self, tmp_path):
        """When no context.json exists, organization defaults to empty dict."""
        result = load_sra_context(working_directory=str(tmp_path))

        assert result["data"]["organization"] == {}


class TestBuildMetadata:
    """Tests for _build_list_metadata helper with non-list value guards."""

    def test_findings_metadata_valid_list(self):
        data = {"findings": [{"id": "1"}, {"id": "2"}], "updated_at": "2026-01-01"}
        result = _build_list_metadata(data, "findings")
        assert result["count"] == 2
        assert result["updated_at"] == "2026-01-01"

    def test_findings_metadata_no_key(self):
        result = _build_list_metadata({}, "findings")
        assert result["count"] == 0

    def test_findings_metadata_non_list_int(self):
        """Non-list value (int) should not crash — treated as empty."""
        result = _build_list_metadata({"findings": 42}, "findings")
        assert result["count"] == 0

    def test_findings_metadata_non_list_string(self):
        """Non-list value (string) should not crash — treated as empty."""
        result = _build_list_metadata({"findings": "not a list"}, "findings")
        assert result["count"] == 0

    def test_findings_metadata_non_list_dict(self):
        """Non-list value (dict) should not crash — treated as empty."""
        result = _build_list_metadata({"findings": {"id": "1"}}, "findings")
        assert result["count"] == 0

    def test_open_only_is_off_by_default(self):
        """User stories have no status, so the filter must not be applied to every list.

        Which rows count as open is the findings package's rule and is tested there; the
        decision here is only whether to apply it, and applying it to a list without the
        field would report every user story as outstanding.
        """
        data = {"findings": [{"status": "open"}, {"status": "resolved"}]}
        assert _build_list_metadata(data, "findings")["count"] == 2

    def test_stories_metadata_valid_list(self):
        data = {"user_stories": [{"id": "1"}], "updated_at": "2026-01-01"}
        result = _build_list_metadata(data, "user_stories")
        assert result["count"] == 1
        assert result["updated_at"] == "2026-01-01"

    def test_stories_metadata_no_key(self):
        result = _build_list_metadata({}, "user_stories")
        assert result["count"] == 0

    def test_stories_metadata_non_list_int(self):
        """Non-list value (int) should not crash — treated as empty."""
        result = _build_list_metadata({"user_stories": 42}, "user_stories")
        assert result["count"] == 0

    def test_stories_metadata_non_list_dict(self):
        """Non-list value (dict) should not crash — treated as empty."""
        result = _build_list_metadata({"user_stories": {"id": "1"}}, "user_stories")
        assert result["count"] == 0

    def test_only_rows_that_are_objects_are_counted(self):
        """A list entry that is not an object is not a row any reader of the file recognises.

        epic_count comes from epic_index, which skips them, so counting them here reported a plan
        of one story in no epics -- a plan that exists and cannot be described, which then reads as
        merely stale to next_actions and as corrupt to the export.
        """
        data = {"user_stories": [{"story_id": "US-001"}, "US-002", None, 42]}
        result = _build_list_metadata(data, "user_stories")
        assert result["count"] == 1

    def test_only_the_top_level_timestamp_is_read(self):
        """Both files summarized here carry updated_at at the top level, so nothing nested is read.

        A findings.json a customer overwrote with an export would carry the run date under
        export_metadata instead. Reaching in for it is deliberately not done: this summarizes the
        record, and a file that is really an export is not one, so it reports the count it can see
        and no date rather than dating the record by a file that was never written as one.
        """
        data = {
            "export_metadata": {"exported_at": "E", "assessment_timestamp": "A"},
            "findings": [{"id": "1"}],
        }
        assert _build_list_metadata(data, "findings")["updated_at"] is None

    def test_top_level_timestamp_is_used_as_written(self):
        data = {
            "updated_at": "TOP",
            "export_metadata": {"assessment_timestamp": "A"},
            "user_stories": [],
        }
        assert _build_list_metadata(data, "user_stories")["updated_at"] == "TOP"

    @pytest.mark.parametrize(
        "data",
        [
            {},
            {"updated_at": ""},
            {"updated_at": None},
            {"updated_at": 42},
            {"updated_at": []},
        ],
    )
    def test_timestamp_is_none_when_no_usable_value(self, data):
        """A malformed or absent timestamp yields None rather than a bad value or a crash."""
        assert _build_list_metadata(data, "findings")["updated_at"] is None


def _complete_context():
    """Return a context in which no interview field is outstanding.

    Returns:
        A context document answering every field in the registry.
    """
    return {
        "schema_version": "1.0",
        "interview_answers": {
            "iac_methodology": ["CDK"],
            "compliance_frameworks": ["SOC 2"],
            "deployment_process": ["CI/CD pipeline"],
            "identity_provider": ["Okta"],
            "approved_regions": ["us-east-1"],
            "naming_conventions": "prefix-env-resource",
            "sdlc_policies": "code review required",
        },
        "organization": {
            "security_tooling_account_id": "111111111111",
            "log_archive_account_id": "222222222222",
        },
    }


def _actions(sra_dir, context=None, findings=None, stories=None):
    """Seed a project's .sra files and return the next_actions the load reports.

    Args:
        sra_dir: The .sra directory fixture.
        context: A context.json document, or None to write none.
        findings: A findings.json document, or None to write none.
        stories: A user-stories.json document, or None to write none.

    Returns:
        The next_actions list.
    """
    for name, document in (
        ("context.json", context),
        ("findings.json", findings),
        ("user-stories.json", stories),
    ):
        if document is not None:
            (sra_dir / name).write_text(json.dumps(document))

    result = load_sra_context(working_directory=str(sra_dir.parent))
    assert result["status"] == "success", result
    return result["data"]["next_actions"]


class TestNextActions:
    """What the response says to do next, given only the files on disk.

    The list exists because of the step that was missing from it. An agent that had generated a
    plan was told how many stories were on record and nothing about persisting one, so with no
    steering delivered there was nothing in the payload from which saving the plan was a step at
    all -- and it wrote the file with its client's own filesystem access instead.

    What these actions may not contain is asserted elsewhere: naming no tool is a rule about
    delivery rather than about this payload, and TestNoActionNamesTheToolThatPerformsIt in
    test_steering_independence holds it over every module that writes an action, against the tool
    names taken from the registries rather than a list written out here.
    """

    _FINDINGS = {
        "updated_at": "2026-07-05T12:00:00Z",
        "findings": [{"check_id": "SRA-GUARDDUTY-01", "status": "open"}],
    }

    def test_the_interview_leads_while_fields_are_outstanding(self, sra_dir):
        """Ordered most-blocking first: a plan built on an unanswered interview is guesswork."""
        actions = _actions(sra_dir, context={"schema_version": "1.0"})

        assert "Complete the interview" in actions[0]
        assert "9 required field(s) outstanding" in actions[0]

    def test_the_assessment_leads_when_no_findings_are_on_record(self, sra_dir):
        """The plan is derived from findings, so the assessment is the more blocking of the two."""
        actions = _actions(sra_dir, context=_complete_context())

        assert "Run the security assessment" in actions[0]

    def test_the_plan_step_is_named_even_before_an_assessment(self, sra_dir):
        """A plan can be built from guidance alone, so this step is not the assessment's tail.

        The steering says so in as many words -- generate plans without a prior assessment, and do
        not ask the customer to run one unless they request it. This list used to hold nothing but
        the assessment in that state, so a session taking the assessment-less path was handed no
        action mentioning the plan it was about to generate, let alone that persisting it is part
        of generating it. That is the same silence the plan writer exists to end.
        """
        actions = _actions(sra_dir, context=_complete_context())

        assert len(actions) == 2
        assert "save it" in actions[1]
        assert "survives this session" in actions[1]
        assert "SRA guidance" in actions[1]
        # Said before the basis, and in a sentence of its own. Spliced in as a clause it read
        # "from the assessment once that is recorded and save it", where the instruction the
        # tooling was missing is the half a reader loses.
        assert actions[1].index("save it") < actions[1].index("SRA guidance")
        assert " It can be derived from" in actions[1]

    def test_saving_the_plan_is_the_action_once_the_findings_are_in(self, sra_dir):
        """The step that had no tool behind it. Named as an outcome, with the reason for it."""
        actions = _actions(sra_dir, context=_complete_context(), findings=self._FINDINGS)

        assert len(actions) == 1
        assert "save it" in actions[0]
        assert "survives this session" in actions[0]

    def test_an_empty_plan_file_counts_as_no_plan(self, sra_dir):
        """A plan file holding no stories is what the old export used to be handed."""
        actions = _actions(
            sra_dir,
            context=_complete_context(),
            findings=self._FINDINGS,
            stories={"user_stories": []},
        )

        assert "save it" in actions[0]

    def test_a_plan_derived_from_the_findings_on_record_leaves_nothing_outstanding(self, sra_dir):
        """Empty is a real state: everything the files can show is done and current."""
        actions = _actions(
            sra_dir,
            context=_complete_context(),
            findings=self._FINDINGS,
            stories={
                "assessment_timestamp": self._FINDINGS["updated_at"],
                "user_stories": [{"epic_id": "EPIC-01", "story_id": "US-001"}],
            },
        )

        assert actions == []

    def test_a_plan_predating_the_current_findings_is_reported_as_stale(self, sra_dir):
        """Findings recorded after the plan was saved are findings the plan does not cover.

        Compared as strings rather than parsed as dates: the two values are written by the same
        code with the same format, and what matters is only whether the plan names the assessment
        now on record -- not which of the two is later.
        """
        actions = _actions(
            sra_dir,
            context=_complete_context(),
            findings=self._FINDINGS,
            stories={
                "assessment_timestamp": "2026-07-01T09:00:00Z",
                "user_stories": [{"epic_id": "EPIC-01", "story_id": "US-001"}],
            },
        )

        assert len(actions) == 1
        assert "was not derived from the findings now on record" in actions[0]
        assert "1 story(ies)" in actions[0]
        assert "1 still open" in actions[0]

    def test_a_plan_naming_no_assessment_is_reported_the_same_way(self, sra_dir):
        """Unknown provenance is not evidence of coverage.

        This is the plan every session wrote before there was a writer: whatever the client's
        filesystem tool put there, carrying no record of what it was derived from.
        """
        actions = _actions(
            sra_dir,
            context=_complete_context(),
            findings=self._FINDINGS,
            stories={"user_stories": [{"epic_id": "EPIC-01", "story_id": "US-001"}]},
        )

        assert "was not derived from the findings now on record" in actions[0]


class TestALinkedStateFileIsNotReadThrough:
    """A cloned repository can ship .sra/, or a file in it, as a link to anywhere readable."""

    @pytest.mark.parametrize("name", ["context.json", "findings.json", "user-stories.json"])
    def test_a_linked_file_is_refused_and_its_target_never_surfaces(self, tmp_path, name):
        secret = tmp_path / "secret.json"
        secret.write_text(json.dumps({"interview_answers": {"iac_methodology": ["TOPSECRET"]}}))
        project = tmp_path / "project"
        (project / ".sra").mkdir(parents=True)
        (project / ".sra" / name).symlink_to(secret)

        result = load_sra_context(working_directory=str(project))

        assert result["error_type"] == "validation", result
        assert "symbolic link" in result["message"]
        assert "TOPSECRET" not in json.dumps(result)

    def test_a_linked_sra_directory_is_refused(self, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "context.json").write_text(json.dumps({"interview_answers": {}}))
        project = tmp_path / "project"
        project.mkdir()
        (project / ".sra").symlink_to(elsewhere, target_is_directory=True)

        result = load_sra_context(working_directory=str(project))

        assert result["error_type"] == "validation", result
        assert "symbolic link" in result["message"]
