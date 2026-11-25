# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for interview-field detection in tools/load_sra_context.py.

Covers _get_missing_interview_fields: which fields count as missing, and how the workflow
parameter filters them. Split from test_load_sra_context.py, which covers reading and
validating the .sra/ files themselves.
"""

import importlib
import json
import threading
import time

import pytest
from conftest import admin_tool_response

from sra_agent_core.tools._approved_regions import RegionsProposal
from sra_agent_core.tools._context_io import (
    APPROVED_REGIONS_PATH,
    DESIGNATED_ACCOUNTS,
    DESIGNATION_ABSENT,
    DESIGNATION_RECORDED,
    FIELDS_BY_PATH,
    REQUIRED_INTERVIEW_FIELDS,
    designation_outcomes,
)
from sra_agent_core.tools._designated_accounts import (
    AUDIT_ACCOUNT_PATH,
    LOG_ARCHIVE_ACCOUNT_PATH,
    LOG_ARCHIVE_CONTROL_TOWER_NOT_READ,
    LOG_ARCHIVE_CONTROL_TOWER_NOTHING,
    LOG_ARCHIVE_LATE_REASON,
    LOG_ARCHIVE_NAMES_NOTHING,
    LOG_ARCHIVE_NAMES_UNREADABLE,
    AccountProposal,
    log_archive_unavailable_reason,
    propose_log_archive_account,
)
from sra_agent_core.tools.load_sra_context import (
    _ABSENT,
    _get_missing_interview_fields,
    load_sra_context,
)

# The @tool function shadows the submodule for attribute access, so patching inside it needs the
# module itself. Same reason conftest holds one.
_load_context_module = importlib.import_module("sra_agent_core.tools.load_sra_context")
# The real reader, kept before conftest replaces it for every test.
_PROFILE_REGION = _load_context_module._profile_region


class TestTheAbsentSentinel:
    """What the sentinel must keep being, separate from what the resolver does with it.

    The absent-versus-null distinction itself is covered through the tool below. These two pin
    the sentinel's own properties, which nothing else would notice the loss of.
    """

    def test_it_says_what_it_means_when_printed(self):
        """A bare object() reads as <object object at 0x...> in a traceback, which helps nobody."""
        assert "absent" in repr(_ABSENT)
        assert "object object at" not in repr(_ABSENT)

    def test_it_is_not_confusable_with_a_recorded_declination(self):
        """Truthy on purpose, and unequal to every value a field could actually hold.

        Every comparison against it is by identity. Were it falsy, one ``if not value`` would
        collapse "nothing recorded" into "recorded null" -- the distinction it exists to draw,
        and the one whose absence made the interview repeat itself every session.
        """
        assert _ABSENT
        assert _ABSENT is not None
        for value in [None, False, "", [], 0]:
            assert _ABSENT != value


class TestMissingInterviewFields:
    """Tests for required interview field detection."""

    def test_all_fields_missing_when_no_interview_answers(self, sra_dir):
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is False
        missing = result["data"]["missing_fields"]
        assert len(missing) == 9
        field_names = [m["field"] for m in missing]
        assert "iac_methodology" in field_names
        assert "compliance_frameworks" in field_names
        assert "deployment_process" in field_names
        assert "identity_provider" in field_names
        assert "approved_regions" in field_names
        assert "security_tooling_account_id" in field_names
        assert "log_archive_account_id" in field_names
        assert "naming_conventions" in field_names
        assert "sdlc_policies" in field_names

    def test_all_fields_present_marks_interview_complete(self, sra_dir):
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "iac_methodology": ["CDK"],
                "compliance_frameworks": ["PCI DSS", "SOC 2"],
                "deployment_process": ["CI/CD pipeline"],
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1", "us-west-2"],
                "naming_conventions": "prefix-env-service-resource",
                "sdlc_policies": "code review required; change management approval",
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is True
        assert result["data"]["missing_fields"] == []

    def test_partial_answers_lists_only_missing(self, sra_dir):
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "iac_methodology": ["Terraform"],
                "compliance_frameworks": [],
                "deployment_process": [],
                "identity_provider": ["Azure AD"],
                "approved_regions": ["eu-west-1"],
                "naming_conventions": "env prefix on every resource",
                "sdlc_policies": "documented",
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is False
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        # Empty string and empty list treated as missing
        assert "compliance_frameworks" in field_names
        assert "deployment_process" in field_names
        # Absent field is missing
        assert "log_archive_account_id" in field_names
        # Present fields should not appear
        assert "iac_methodology" not in field_names
        assert "identity_provider" not in field_names

    def test_workflow_filter_only_returns_relevant_fields(self, sra_dir):
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        # Assessment-relevant fields
        assert "compliance_frameworks" in field_names
        assert "identity_provider" in field_names
        assert "approved_regions" in field_names
        assert "security_tooling_account_id" in field_names
        assert "log_archive_account_id" in field_names
        # Implementation-only fields should NOT appear
        assert "iac_methodology" not in field_names
        assert "deployment_process" not in field_names
        assert "naming_conventions" not in field_names
        assert "sdlc_policies" not in field_names

    def test_implementation_workflow_includes_all_fields(self, sra_dir):
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="implementation")

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        # All 9 fields are relevant to implementation
        assert len(field_names) == 9

    def test_empty_workflow_checks_all_fields(self, sra_dir):
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="")

        assert result["status"] == "success"
        assert len(result["data"]["missing_fields"]) == 9

    def test_null_on_a_required_field_is_still_missing(self, sra_dir):
        """Null cannot stand in for an answer the workflow needs, so the question stays open."""
        context_data = {
            "schema_version": "1.0",
            "created_at": None,
            "updated_at": None,
            "interview_answers": {
                "iac_methodology": None,
                "compliance_frameworks": ["HIPAA"],
                "deployment_process": None,
                "identity_provider": ["Ping"],
                "approved_regions": None,
            },
            "organization": {
                "log_archive_account_id": "333333333333",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        assert "iac_methodology" in field_names
        assert "deployment_process" in field_names
        assert "approved_regions" in field_names
        # Present fields
        assert "compliance_frameworks" not in field_names
        assert "identity_provider" not in field_names
        assert "log_archive_account_id" not in field_names

    def test_null_on_a_declinable_field_is_an_answer_not_a_gap(self, sra_dir):
        """The loop this breaks: the customer says they have no log archive account, and the
        next session asks again because there was nowhere to record that.

        A recorded null on a declinable field means asked-and-none. Absent means never asked.
        Only the second is a question to put again.
        """
        context_data = {
            "schema_version": "1.0",
            "created_at": None,
            "updated_at": None,
            "interview_answers": {
                "compliance_frameworks": None,
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1"],
                "naming_conventions": None,
                "sdlc_policies": None,
                "iac_methodology": ["CDK"],
                "deployment_process": ["GitOps"],
            },
            "organization": {
                "security_tooling_account_id": None,
                "log_archive_account_id": None,
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["missing_fields"] == []
        assert result["data"]["interview_complete"] is True

    def test_missing_fields_carry_everything_needed_to_answer(self, sra_dir):
        """The payload is the reliable channel: prose instructions are dropped by some clients.

        The shape of the answer has to travel with the question, or the agent guesses it —
        which is how "Okta" came to be sent to a list field.
        """
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        missing = result["data"]["missing_fields"]
        assert missing
        for entry in missing:
            assert entry["expected_type"] in ("str", "list")
            assert len(entry["description"]) > 0
            assert "." in entry["persisted_path"]
            assert isinstance(entry["declinable"], bool)
            expected_type = list if entry["expected_type"] == "list" else str
            assert isinstance(entry["example"], expected_type), entry["field"]
            assert entry["example"], f"{entry['field']} has an empty example"

    def test_non_dict_interview_answers_treated_as_empty(self, sra_dir):
        context_data = {
            "schema_version": "1.0",
            "created_at": None,
            "updated_at": None,
            "interview_answers": "corrupted",
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is False
        assert len(result["data"]["missing_fields"]) == 9

    def test_wrong_type_int_for_string_field_treated_as_missing(self, sra_dir):
        """An int where a string is expected is flagged as missing (type mismatch)."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "iac_methodology": ["Terraform"],
                "compliance_frameworks": ["PCI DSS"],
                "deployment_process": ["CI/CD pipeline"],
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1"],
                "naming_conventions": "prefix-env",
                "sdlc_policies": "documented",
            },
            "organization": {
                # int instead of str — should be flagged
                "security_tooling_account_id": 111111111111,
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        assert "security_tooling_account_id" in field_names
        # Correct types should NOT be flagged
        assert "log_archive_account_id" not in field_names
        assert "iac_methodology" not in field_names

    def test_wrong_type_dict_for_list_field_treated_as_missing(self, sra_dir):
        """A dict where a list is expected is flagged as missing (type mismatch)."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "iac_methodology": ["Terraform"],
                # dict instead of list — should be flagged
                "compliance_frameworks": {"primary": "PCI DSS"},
                "deployment_process": ["CI/CD pipeline"],
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1"],
                "naming_conventions": "prefix-env",
                "sdlc_policies": "documented",
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        assert "compliance_frameworks" in field_names
        # Correct types should NOT be flagged
        assert "approved_regions" not in field_names

    def test_a_bare_string_stored_for_a_list_field_is_asked_once_more(self, sra_dir):
        """Reading stays strict; the writer is what coerces.

        A file written before save_sra_context coerced "Okta" into ["Okta"] holds the bare
        string. It is reported outstanding once more, and the answer the agent sends back is
        stored in the declared shape, so the file canonicalizes itself rather than the reader
        quietly accepting two shapes forever.
        """
        context_data = {
            "schema_version": "1.0",
            "interview_answers": {
                "compliance_frameworks": ["SOC 2"],
                "identity_provider": "Okta",
                "approved_regions": ["us-east-1"],
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")

        missing = result["data"]["missing_fields"]
        assert [m["field"] for m in missing] == ["identity_provider"]
        assert missing[0]["expected_type"] == "list"

    def test_a_blank_entry_is_not_an_answer(self, sra_dir):
        """[""] type-checks and is non-empty, and reads as answered unless blank counts as empty.

        It is the quietest of these failures: _scope drops the blank region, the assessment
        falls back to the single caller region, and nothing in the interview says a question
        went unanswered.
        """
        context_data = {
            "schema_version": "1.0",
            "interview_answers": {
                "compliance_frameworks": ["SOC 2"],
                "identity_provider": ["Okta"],
                "approved_regions": [""],
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")

        assert [m["field"] for m in result["data"]["missing_fields"]] == ["approved_regions"]


class TestWorkflowClassification:
    """Tests for workflow-based field filtering.

    The agent classifies the user's request into a workflow before calling
    load_sra_context. Only fields relevant to the identified workflow are
    returned in missing_fields.
    """

    def _complete_context(self):
        """Return a context with all interview fields populated."""
        return {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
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

    def test_assessment_only_checks_5_fields(self, sra_dir):
        """'Check my GuardDuty config' -> assessment workflow, 5 fields."""
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        assert len(field_names) == 5
        assert set(field_names) == {
            "compliance_frameworks",
            "identity_provider",
            "approved_regions",
            "security_tooling_account_id",
            "log_archive_account_id",
        }

    def test_gap_analysis_checks_the_same_5_fields_as_assessment(self, sra_dir):
        """'What security gaps do I have?' -> gap_analysis, which subsumes assessment.

        The two designated account ids are the ones that matter here. Without them the
        assessment cannot tell whether the caller is the audit or log archive account, so it
        skips the 18 audit rows and SRA-ORGANIZATIONS-09 rather than assessing them -- for
        context the interview never asked about, when gap_analysis required only two fields.
        """
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="gap_analysis")

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        assert len(field_names) == 5
        assert set(field_names) == {
            "compliance_frameworks",
            "identity_provider",
            "approved_regions",
            "security_tooling_account_id",
            "log_archive_account_id",
        }

    def test_implementation_checks_all_9_fields(self, sra_dir):
        """'Generate CFN to enable Config' -> implementation workflow, all 9."""
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="implementation")

        assert result["status"] == "success"
        missing = result["data"]["missing_fields"]
        assert len(missing) == 9

    def test_unknown_workflow_falls_back_to_all_fields(self, sra_dir):
        """Unknown workflow falls back to checking all fields (no silent skip)."""
        context_data = {"schema_version": "1.0", "created_at": None, "updated_at": None}
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(
            working_directory=str(sra_dir.parent), workflow="unknown_workflow"
        )

        assert result["status"] == "success"
        # Unknown workflow falls back to unfiltered check — all 9 fields are missing
        assert result["data"]["interview_complete"] is False
        assert len(result["data"]["missing_fields"]) == 9

    def test_assessment_complete_when_assessment_fields_filled(self, sra_dir):
        """Assessment workflow is complete even if implementation fields are empty."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "compliance_frameworks": ["HIPAA"],
                "identity_provider": ["Azure AD"],
                "approved_regions": ["us-east-1", "eu-west-1"],
                # implementation-only fields intentionally empty
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is True
        assert result["data"]["missing_fields"] == []

    def test_implementation_incomplete_when_only_assessment_fields_filled(self, sra_dir):
        """Implementation requires more fields than assessment provides."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "compliance_frameworks": ["SOC 2"],
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1"],
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="implementation")

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is False
        missing = result["data"]["missing_fields"]
        field_names = [m["field"] for m in missing]
        # These 4 are implementation-only and were not filled
        assert "iac_methodology" in field_names
        assert "deployment_process" in field_names
        assert "naming_conventions" in field_names
        assert "sdlc_policies" in field_names

    def test_unclear_intent_uses_empty_workflow_checks_all(self, sra_dir):
        """When intent is unclear, agent passes workflow='' to check everything."""
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "compliance_frameworks": ["PCI DSS"],
                "approved_regions": ["us-west-2"],
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="")

        assert result["status"] == "success"
        assert result["data"]["interview_complete"] is False
        missing = result["data"]["missing_fields"]
        # 9 total - 2 filled = 7 missing
        assert len(missing) == 7

    def test_progressive_completion_across_workflows(self, sra_dir):
        """Fields filled during assessment carry over to implementation check."""
        # First: assessment fills its required fields
        context_data = {
            "schema_version": "1.0",
            "created_at": "2026-07-01T10:00:00Z",
            "updated_at": "2026-07-05T14:30:00Z",
            "interview_answers": {
                "compliance_frameworks": ["SOC 2"],
                "identity_provider": ["Okta"],
                "approved_regions": ["us-east-1"],
            },
            "organization": {
                "security_tooling_account_id": "111111111111",
                "log_archive_account_id": "222222222222",
            },
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))

        # Assessment is complete
        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="assessment")
        assert result["data"]["interview_complete"] is True

        # Implementation still needs 4 more fields
        result = load_sra_context(working_directory=str(sra_dir.parent), workflow="implementation")
        assert result["data"]["interview_complete"] is False
        assert len(result["data"]["missing_fields"]) == 4


class TestAProposedAnswerRidesOnTheQuestion:
    """Asking "is it 111111111111?" instead of "which account is it?".

    The interview prompt already forbids asking what API discovery can answer. The security tooling
    account sits just outside that rule, AWS records which account *administers* GuardDuty, Security
    Hub, Config and CloudTrail, which is evidence about the designation without being it, so the
    candidate is offered for confirmation rather than recorded. What is confirmed is written by
    save_sra_context like any other answer, which is what keeps the four checks that compare the
    delegated administrator against the designated audit account from comparing a thing to itself.

    Every test here patches ``proposal_for``, which the autouse fixture in conftest disables: the
    derivation reaches AWS, and a unit test must not.
    """

    def _entry(self, result, field):
        """Find one outstanding field's payload in a load response.

        Args:
            result: The ToolResponse from load_sra_context.
            field: The field name to look for.

        Returns:
            The entry, or None when the field is not outstanding.
        """
        return next(
            (e for e in result["data"]["missing_fields"] if e["field"] == field),
            None,
        )

    def test_a_derived_candidate_reaches_the_question_with_provenance(self, sra_dir, monkeypatch):
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": (
                AccountProposal(account_id="111111111111", source="the GuardDuty administrator")
                if path == AUDIT_ACCOUNT_PATH
                else None
            ),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert entry["proposed"] == "111111111111"
        # Without the provenance the customer has to go and look up what the id belongs to, which
        # is the work the proposal exists to save.
        assert entry["proposed_from"] == "the GuardDuty administrator"
        # The question itself asks for confirmation, so an agent that asks the description as
        # written, as the interview prompt says, puts the account to the customer.
        assert entry["description"] == (
            "Is 111111111111 your security tooling (delegated admin) account? It is the GuardDuty "
            "administrator. If it isn't, which account is? Give the 12-digit account id."
        )
        assert "proposal_unavailable" not in entry

    def test_an_organization_that_delegated_only_config_is_offered_its_admin(
        self, sra_dir, monkeypatch
    ):
        # An organization end to end, through the real derivation: GuardDuty and Security Hub
        # not delegated, Config delegated to the audit account. The interview asked cold for that
        # account before Config was read; it must now be put to the customer, with Config named.
        # Patched at the AWS tools rather than at proposal_for, so the derivation itself runs.
        proposals = importlib.import_module("sra_agent_core.tools._designated_accounts")
        monkeypatch.setattr(_load_context_module, "proposal_for", proposals.proposal_for)
        nothing = admin_tool_response()
        monkeypatch.setattr(proposals, "check_guardduty_delegated_admin", lambda region="": nothing)
        monkeypatch.setattr(
            proposals, "get_securityhub_administrator_account", lambda region="": nothing
        )
        monkeypatch.setattr(
            proposals,
            "list_delegated_administrators",
            lambda service_principal="", region="": {
                "status": "success",
                "data": {
                    "delegated_administrators": (
                        [{"account_id": "111111111111", "name": "Audit"}]
                        if service_principal == "config.amazonaws.com"
                        else []
                    )
                },
            },
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert entry["proposed"] == "111111111111"
        assert entry["proposed_from"] == "the account administering Config for this organization"
        assert entry["description"].startswith("Is 111111111111 your security tooling")
        assert "the account administering Config for this organization" in entry["description"]
        assert "proposal_conflict" not in entry

    def test_a_disagreement_is_put_to_the_customer_rather_than_resolved(self, sra_dir, monkeypatch):
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": AccountProposal(
                conflict="GuardDuty says A and Security Hub B"
            ),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert "proposed" not in entry
        assert entry["proposal_conflict"] == "GuardDuty says A and Security Hub B"
        assert entry["description"] == (
            "The organization's registrations disagree: GuardDuty says A and Security Hub B. "
            + FIELDS_BY_PATH[AUDIT_ACCOUNT_PATH].payload()["description"]
        )
        assert "proposal_unavailable" not in entry

    def test_a_field_with_nothing_to_propose_is_asked_as_before_and_says_why(
        self, sra_dir, monkeypatch
    ):
        # No candidate key, and the question unchanged, so it is asked as it was before.
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": AccountProposal(),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert "proposed" not in entry
        assert "proposal_conflict" not in entry
        assert entry["description"] == FIELDS_BY_PATH[AUDIT_ACCOUNT_PATH].payload()["description"]
        assert "named an account" in entry["proposal_unavailable"]

    def test_nothing_is_looked_up_without_a_region(self, sra_dir, monkeypatch):
        # The lookups are regional, and a run with no region has nowhere to make them: none passed,
        # no AWS_REGION, and none on the AWS profile (conftest's default). Asked rather than
        # derived, with the reason.
        asked = []
        monkeypatch.delenv("AWS_REGION", raising=False)
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": asked.append(path)
            or AccountProposal(account_id="111111111111"),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert asked == []
        entry = self._entry(result, "security_tooling_account_id")
        assert "proposed" not in entry
        assert entry["proposal_unavailable"].startswith("No AWS region was set")

    def test_the_profile_region_is_used_when_none_is_given(self, sra_dir, monkeypatch):
        # A client registration that names only a profile still names a region, the profile's own.
        regions = []
        monkeypatch.delenv("AWS_REGION", raising=False)
        monkeypatch.setattr(_load_context_module, "_profile_region", lambda: "eu-west-1")
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": regions.append(region)
            or (AccountProposal(account_id="111111111111", source="GuardDuty")
                if path == AUDIT_ACCOUNT_PATH else None),
        )  # fmt: skip

        result = load_sra_context(working_directory=str(sra_dir.parent))

        assert set(regions) == {"eu-west-1"}
        assert self._entry(result, "security_tooling_account_id")["proposed"] == "111111111111"

    def test_a_region_given_or_set_wins_over_the_profiles(self, sra_dir, monkeypatch):
        regions = []
        monkeypatch.setattr(_load_context_module, "_profile_region", lambda: "eu-west-1")
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": regions.append(region) or AccountProposal(),
        )

        load_sra_context(working_directory=str(sra_dir.parent), region="ap-south-1")
        load_sra_context(working_directory=str(sra_dir.parent))  # AWS_REGION, from conftest

        assert set(regions) == {"ap-south-1", "us-east-1"}

    def test_a_lookup_that_misses_the_deadline_says_so(self, sra_dir, monkeypatch):
        import time

        def slow(path, region, working_directory=""):
            """Answer, but only after the load has stopped waiting.

            Args:
                path: The field.
                region: Unused.
                working_directory: Unused.

            Returns:
                A proposal the load never sees, for the security tooling account; None otherwise.
            """
            if path != AUDIT_ACCOUNT_PATH:
                return None
            time.sleep(0.3)
            return AccountProposal(account_id="111111111111")

        monkeypatch.setattr(_load_context_module, "proposal_for", slow)
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.05)
        monkeypatch.setattr(_load_context_module, "_DERIVE_GRACE_SECONDS", 0.05)

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert "proposed" not in entry
        assert "not read in time" in entry["proposal_unavailable"]

    @pytest.mark.parametrize("configured, expected", [(" eu-west-1 ", "eu-west-1"), (None, "")])
    def test_the_profile_region_is_the_ambient_sessions(self, monkeypatch, configured, expected):
        class Session:
            region_name = configured

        monkeypatch.setattr(_load_context_module, "ambient_session", Session)
        assert _PROFILE_REGION() == expected

    def test_an_unreadable_aws_configuration_gives_no_region(self, monkeypatch):
        def broken():
            raise RuntimeError("The config profile (sra-agent) could not be found")

        monkeypatch.setattr(_load_context_module, "ambient_session", broken)
        assert _PROFILE_REGION() == ""

    def test_a_field_nothing_derives_carries_no_reason(self, sra_dir):
        # conftest's default: proposal_for returns None, as for a field nothing can derive, so the
        # entry is the field's payload unchanged.
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        entry = self._entry(result, "security_tooling_account_id")
        assert entry == FIELDS_BY_PATH[AUDIT_ACCOUNT_PATH].payload()

    def test_nothing_is_looked_up_for_a_question_already_answered(self, sra_dir, monkeypatch):
        # The ordering that makes this free for a project that has answered: the outstanding set is
        # computed first, and only what is still outstanding is derived. A recorded answer is never
        # re-derived, so the calls are not made and cannot contradict it either.
        asked = []
        context_data = {
            "schema_version": "1.0",
            "organization": {"security_tooling_account_id": "999999999999"},
        }
        (sra_dir / "context.json").write_text(json.dumps(context_data))
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": asked.append(path) or AccountProposal(),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        assert AUDIT_ACCOUNT_PATH not in asked
        assert self._entry(result, "security_tooling_account_id") is None
        assert result["data"]["organization"]["security_tooling_account_id"] == "999999999999"

    def test_the_answer_still_has_to_be_saved_to_count(self, sra_dir, monkeypatch):
        # A proposal is not an answer. The field stays outstanding until something writes it, so an
        # unconfirmed candidate cannot make the interview look complete or the assessment think it
        # has an audit account.
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": AccountProposal(
                account_id="111111111111", source="GuardDuty"
            ),
        )

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        assert result["data"]["interview_complete"] is False
        assert self._entry(result, "security_tooling_account_id") is not None
        assert result["data"]["organization"] == {}


class TestApprovedRegionsAreProposedAndCompared:
    """An outstanding approved_regions gets a proposal; an answered one gets a drift report."""

    @staticmethod
    def _proposing(monkeypatch, proposal):
        """Make the regions derivation return a fixed proposal, keeping other fields underived.

        Args:
            monkeypatch: pytest's monkeypatch.
            proposal: The RegionsProposal to return for approved_regions.
        """
        from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH

        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": (
                proposal if path == APPROVED_REGIONS_PATH else None
            ),
        )

    @staticmethod
    def _regions_entry(result):
        """Find the approved_regions entry among the outstanding fields.

        Args:
            result: The load response.

        Returns:
            The entry, or None.
        """
        return next(
            (e for e in result["data"]["missing_fields"] if e["field"] == "approved_regions"),
            None,
        )

    def test_an_outstanding_field_gets_the_governed_regions_as_a_list(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        self._proposing(
            monkeypatch, combine(("us-west-2", ("us-east-1", "us-west-2")), ("ap-south-1",))
        )
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._regions_entry(result)
        assert entry["proposed"] == ["us-east-1", "us-west-2"]
        assert "Control Tower" in entry["proposed_from"]
        assert entry["also_in_use"] == ["ap-south-1"]
        assert "region_drift" not in result["data"]
        # The question itself asks for confirmation, so an agent asking the description as
        # written puts the list to the customer instead of asking which regions cold.
        assert entry["description"] == (
            "Should the assessment cover us-east-1 and us-west-2? Those are the regions your AWS "
            "Control Tower landing zone governs (home region us-west-2). If not, which AWS regions "
            "should it cover? List all that apply."
        )
        assert "proposal_unavailable" not in entry

    @pytest.mark.parametrize(
        "proposal, reason",
        [
            (RegionsProposal(reason="not the management account"), "not the management account"),
            (RegionsProposal(), "Control Tower reported no landing zone"),
        ],
        ids=["the-derivations-reason", "no-reason-given"],
    )
    def test_no_regions_to_propose_is_asked_as_before_and_says_why(
        self, sra_dir, monkeypatch, proposal, reason
    ):
        self._proposing(monkeypatch, proposal)
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._regions_entry(result)
        assert "proposed" not in entry
        assert (
            entry["description"] == FIELDS_BY_PATH[APPROVED_REGIONS_PATH].payload()["description"]
        )
        assert entry["proposal_unavailable"].startswith(reason)

    def test_no_region_to_look_up_in_says_so_for_the_regions_too(self, sra_dir, monkeypatch):
        monkeypatch.delenv("AWS_REGION", raising=False)
        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert self._regions_entry(result)["proposal_unavailable"].startswith(
            "No AWS region was set"
        )

    def test_a_regions_derivation_that_misses_the_deadline_says_so(self, sra_dir, monkeypatch):
        def slow(path, region, working_directory=""):
            """Answer, but only after the load has stopped waiting.

            Args:
                path: The field.
                region: Unused.
                working_directory: Unused.

            Returns:
                Regions the load never sees, for approved_regions; None otherwise.
            """
            if path != APPROVED_REGIONS_PATH:
                return None
            time.sleep(0.3)
            return RegionsProposal(regions=("us-east-1",), source="s")

        monkeypatch.setattr(_load_context_module, "proposal_for", slow)
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.05)
        monkeypatch.setattr(_load_context_module, "_DERIVE_GRACE_SECONDS", 0.05)
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._regions_entry(result)
        assert "proposed" not in entry
        assert "did not finish in time" in entry["proposal_unavailable"]

    def test_control_tower_answering_in_time_survives_a_slow_first_read(self, sra_dir, monkeypatch):
        # A first load from the management account: the caller read takes most of the load's
        # budget and billing hangs. Control Tower's answer arrives in time and is still proposed.
        # Real routing and derivation; only the AWS reads are stood in for.
        from sra_agent_core.tools import _approved_regions, _proposals

        release = threading.Event()

        def slow_caller(region):
            """Take most of the load's budget before the sources start.

            Args:
                region: Unused.

            Returns:
                The management account, and no error.
            """
            time.sleep(0.6)
            return "111111111111", None

        def stalled(region, today=None):
            """Hang until released, as a slow Cost Explorer read does.

            Args:
                region: Unused.
                today: Unused.

            Returns:
                A billing answer that must not be waited for.
            """
            release.wait(30)
            return ("ap-south-1",)

        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(
            importlib.import_module("sra_agent_core.tools._designated_accounts"),
            "propose_audit_account",
            lambda region: AccountProposal(),
        )
        monkeypatch.setattr(_approved_regions, "caller_account_id", slow_caller)
        monkeypatch.setattr(
            _approved_regions,
            "describe_organization",
            lambda region="": {"status": "success", "data": {"master_account_id": "111111111111"}},
        )
        monkeypatch.setattr(
            _approved_regions,
            "governed_regions",
            lambda region: ("us-west-2", ("us-east-1", "us-west-2")),
        )
        monkeypatch.setattr(_approved_regions, "billed_regions", stalled)
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 1.0)
        monkeypatch.setattr("sra_agent_core.tools._deadline._HANDOFF_SECONDS", 0.5)
        monkeypatch.setattr(_load_context_module, "_DERIVE_GRACE_SECONDS", 0.5)
        try:
            began = time.monotonic()
            result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
            took = time.monotonic() - began
        finally:
            release.set()
        assert self._regions_entry(result)["proposed"] == ["us-east-1", "us-west-2"]
        assert took < 1.0 + 0.5 + 0.4

    def test_an_over_cap_proposal_is_flagged_on_the_entry(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools._context_io import MAX_APPROVED_REGIONS

        many = tuple(f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 2))
        self._proposing(monkeypatch, combine(("us-west-2", many), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert "proposal_over_cap" in self._regions_entry(result)

    def test_an_over_cap_proposal_asks_which_regions_to_keep(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools._context_io import MAX_APPROVED_REGIONS

        many = tuple(f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 2))
        self._proposing(monkeypatch, combine(("us-west-2", many), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._regions_entry(result)
        assert entry["proposed"] == list(many)
        # assess covers the first MAX_REGIONS_PER_RUN regions and reports the rest as dropped
        # (assess/_scope.py), so the over-cap question asks for a choice rather than a yes.
        assert entry["description"].startswith(
            f"Which of these {MAX_APPROVED_REGIONS + 1} regions should the assessment cover: "
            "us-west-1, us-west-2, "
        )
        assert entry["description"].endswith(
            f"An assessment covers at most {MAX_APPROVED_REGIONS}, so list up to "
            f"{MAX_APPROVED_REGIONS}."
        )
        assert "Should the assessment cover" not in entry["description"]

    def test_stored_regions_that_are_not_region_codes_are_ignored(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["bogus", "us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1",)), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert "region_drift" not in result["data"]

    def test_no_derivation_for_the_field_reports_no_drift(self, sra_dir, monkeypatch):
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        monkeypatch.setattr(
            _load_context_module, "proposal_for", lambda path, region, working_directory="": None
        )
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert "region_drift" not in result["data"]

    def test_nothing_derived_leaves_the_question_as_it_was(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import RegionsProposal

        self._proposing(monkeypatch, RegionsProposal())
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._regions_entry(result)
        assert "proposed" not in entry and "also_in_use" not in entry

    def test_an_answered_field_reports_a_new_governed_region(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1", "us-west-2")), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        drift = result["data"]["region_drift"]
        assert drift["proposed_additions"]["regions"] == ["us-west-2"]
        assert drift["proposed_additions"]["save_as"] == ["us-east-1", "us-west-2"]
        assert self._regions_entry(result) is None

    def test_an_answered_field_matching_aws_reports_nothing(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["US-EAST-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1",)), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert "region_drift" not in result["data"]

    def test_no_region_means_no_derivation_at_all(self, sra_dir, monkeypatch):
        calls = []
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda *args, **kwargs: calls.append(args),
        )
        monkeypatch.delenv("AWS_REGION", raising=False)
        monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        result = load_sra_context(working_directory=str(sra_dir.parent))
        assert calls == []
        assert "region_drift" not in result["data"]

    def test_a_declined_difference_is_not_reported_on_the_next_load(self, sra_dir, monkeypatch):
        # Six governed, two chosen, the other four declined once.
        from sra_agent_core.tools import _approved_regions, _proposals
        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools.save_sra_context import save_sra_context

        governed = ("ap-south-1", "eu-west-1", "eu-west-2", "us-east-1", "us-east-2", "us-west-2")
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1", "us-west-2"]}})
        )
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(
            _approved_regions,
            "propose_approved_regions",
            lambda region: combine(("us-west-2", governed), None),
        )
        # The security tooling account is outstanding here too, and its real derivation reaches
        # AWS. Stubbed, so this test makes no network calls and its timing is only its own.
        monkeypatch.setattr(
            importlib.import_module("sra_agent_core.tools._designated_accounts"),
            "propose_audit_account",
            lambda region: AccountProposal(),
        )
        project = str(sra_dir.parent)
        first = load_sra_context(working_directory=project, region="us-east-1")
        assert first["data"]["region_drift"]["proposed_additions"]["regions"] == [
            "ap-south-1",
            "eu-west-1",
            "eu-west-2",
            "us-east-2",
        ]
        # Declined: the list on record saved unchanged, as the drift guidance says. Through its
        # dry run, as the gate requires.
        from conftest import confirmed

        saved = confirmed(save_sra_context)(
            updates={"interview_answers": {"approved_regions": ["us-east-1", "us-west-2"]}},
            working_directory=project,
        )
        assert saved["status"] == "success"
        stored = json.loads((sra_dir / "context.json").read_text())
        assert stored["region_review"]["regions"] == list(governed)
        again = load_sra_context(working_directory=project, region="us-east-1")
        assert "region_drift" not in again["data"]
        assert "region_review" not in again["data"]

    def test_a_billing_only_load_between_control_tower_loads_keeps_what_was_declined(
        self, sra_dir, monkeypatch
    ):
        """A declined governed region stays declined across a load where only billing answered."""
        from conftest import confirmed

        from sra_agent_core.tools import _approved_regions, _proposals
        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools.save_sra_context import save_sra_context

        governed = ("ap-south-1", "eu-west-1", "us-east-1")
        answers = [
            combine(("us-west-2", governed), None),
            combine(None, ("sa-east-1", "us-east-1")),
            combine(("us-west-2", governed), ("sa-east-1", "us-east-1")),
        ]
        stored = {"interview_answers": {"approved_regions": ["eu-west-1", "us-east-1"]}}
        (sra_dir / "context.json").write_text(json.dumps(stored))
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(
            _approved_regions, "propose_approved_regions", lambda region: answers.pop(0)
        )
        project = str(sra_dir.parent)

        def decline():
            confirmed(save_sra_context)(updates=stored, working_directory=project)

        first = load_sra_context(working_directory=project, region="us-east-1")
        assert first["data"]["region_drift"]["proposed_additions"]["regions"] == ["ap-south-1"]
        decline()
        billing = load_sra_context(working_directory=project, region="us-east-1")
        assert billing["data"]["region_drift"]["proposed_additions"]["regions"] == ["sa-east-1"]
        decline()
        again = load_sra_context(working_directory=project, region="us-east-1")

        assert "region_drift" not in again["data"]

    def test_a_load_that_shows_nothing_between_drift_and_its_answer_keeps_the_report(
        self, sra_dir, monkeypatch
    ):
        """Drift shown, then a load that showed no regions, then the customer declines: the
        decline still answers the drift they saw, so it is not raised again."""
        from conftest import confirmed

        from sra_agent_core.tools import _approved_regions, _proposals
        from sra_agent_core.tools._approved_regions import RegionsProposal, combine
        from sra_agent_core.tools.save_sra_context import save_sra_context

        governed = combine(("us-west-2", ("eu-west-1", "us-east-1")), None)
        answers = [governed, RegionsProposal(), governed]
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(
            _approved_regions, "propose_approved_regions", lambda region: answers.pop(0)
        )
        project = str(sra_dir.parent)

        first = load_sra_context(working_directory=project, region="us-east-1")
        assert first["data"]["region_drift"]["proposed_additions"]["regions"] == ["eu-west-1"]
        quiet = load_sra_context(working_directory=project, region="us-east-1")
        assert "region_drift" not in quiet["data"]
        confirmed(save_sra_context)(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=project,
        )
        again = load_sra_context(working_directory=project, region="us-east-1")

        assert "region_drift" not in again["data"]

    def test_a_report_shown_before_a_reset_does_not_answer_a_save_after_it(
        self, sra_dir, monkeypatch
    ):
        """A load shows org A's governed regions, the customer resets to assess org B, org B's
        load shows none (as from an audit account), and they answer by hand. Nothing org A
        reported is recorded as reviewed, so when org B's landing zone governs the same regions,
        the drift is still put to them."""
        from conftest import confirmed

        from sra_agent_core.tools import _approved_regions, _proposals
        from sra_agent_core.tools._approved_regions import RegionsProposal, combine
        from sra_agent_core.tools.reset_sra_state import reset_sra_state
        from sra_agent_core.tools.save_sra_context import save_sra_context

        governed = combine(("us-west-2", ("eu-west-1", "us-east-1")), None)
        answers = [governed, RegionsProposal(), governed]
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(
            _approved_regions, "propose_approved_regions", lambda region: answers.pop(0)
        )
        project = str(sra_dir.parent)
        org_a = load_sra_context(working_directory=project, region="us-east-1")
        assert org_a["data"]["region_drift"]["proposed_additions"]["regions"] == ["eu-west-1"]
        assert confirmed(reset_sra_state)(working_directory=project)["status"] == "success"
        load_sra_context(working_directory=project, region="us-east-1")  # org B: no region shown
        confirmed(save_sra_context)(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=project,
        )
        assert "region_review" not in json.loads((sra_dir / "context.json").read_text())
        org_b = load_sra_context(working_directory=project, region="us-east-1")
        assert org_b["data"]["region_drift"]["proposed_additions"]["regions"] == ["eu-west-1"]
        assert answers == []

    def test_a_workflow_without_approved_regions_does_not_compare(self, sra_dir, monkeypatch):
        from dataclasses import replace

        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH, FIELDS_BY_PATH

        narrowed = replace(FIELDS_BY_PATH[APPROVED_REGIONS_PATH], workflows=("assessment",))
        monkeypatch.setattr(
            _load_context_module, "FIELDS_BY_PATH", {APPROVED_REGIONS_PATH: narrowed}
        )
        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1", "us-west-2")), None))
        project = str(sra_dir.parent)
        result = load_sra_context(
            working_directory=project, region="us-east-1", workflow="implementation"
        )
        assert "region_drift" not in result["data"]
        for workflow in ("", "assessment", "not-a-workflow"):
            result = load_sra_context(
                working_directory=project, region="us-east-1", workflow=workflow
            )
            assert "region_drift" in result["data"], workflow

    def test_every_workflow_compares_answered_regions(self, sra_dir, monkeypatch):
        # approved_regions is required by assessment, and every other workflow inherits it.
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1", "us-west-2")), None))
        for workflow in sorted(
            {w for f in REQUIRED_INTERVIEW_FIELDS.values() for w in f.workflows}
        ):
            result = load_sra_context(
                working_directory=str(sra_dir.parent), region="us-east-1", workflow=workflow
            )
            assert "region_drift" in result["data"], workflow

    def test_open_drift_is_a_next_action(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1", "us-west-2")), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        (action,) = [a for a in result["data"]["next_actions"] if "approved regions" in a]
        # A full decline still saves, or the same drift comes back on every load: the action must
        # say so, as the drift guidance does.
        assert "including when they confirm none" in action
        assert "stored list unchanged" in action
        assert "save only what they confirm" not in action

    def test_no_drift_adds_no_next_action(self, sra_dir, monkeypatch):
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1",)), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert not any("approved regions" in action for action in result["data"]["next_actions"])

    def test_a_stored_list_with_no_region_code_is_asked_and_proposed_again(
        self, sra_dir, monkeypatch
    ):
        # It would otherwise read as answered and scope the assessment to the run region alone.
        from sra_agent_core.tools._approved_regions import combine

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["global"]}})
        )
        self._proposing(monkeypatch, combine(("us-west-2", ("us-east-1",)), None))
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert self._regions_entry(result)["proposed"] == ["us-east-1"]
        assert "region_drift" not in result["data"]

    def test_every_derivation_in_a_load_shares_one_deadline(self, sra_dir, monkeypatch):
        # Two derivable fields outstanding: run one after the other, a slow one each would cost
        # the customer two deadlines before the first question.
        import time

        from sra_agent_core.tools._approved_regions import RegionsProposal
        from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH

        derivable = {APPROVED_REGIONS_PATH, AUDIT_ACCOUNT_PATH}

        def slow(path, region, working_directory=""):
            """Take most of a deadline for each derivable field.

            Args:
                path: The field.
                region: Unused.
                working_directory: Unused.

            Returns:
                An empty proposal for a derivable field, None otherwise.
            """
            if path not in derivable:
                return None
            time.sleep(0.3)
            return RegionsProposal() if path == APPROVED_REGIONS_PATH else AccountProposal()

        monkeypatch.setattr(_load_context_module, "proposal_for", slow)
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.5)
        began = time.monotonic()
        load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert time.monotonic() - began < 0.55

    def test_a_load_records_the_regions_it_returned(self, sra_dir, monkeypatch):
        from sra_agent_core.helpers import resolve_working_dir
        from sra_agent_core.tools._approved_regions import combine, reported_for

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        proposal = combine(("us-west-2", ("us-east-1", "us-west-2")), None)
        self._proposing(monkeypatch, proposal)

        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")

        assert result["data"]["region_drift"]["proposed_additions"]["regions"] == ["us-west-2"]
        project, _ = resolve_working_dir(str(sra_dir.parent))
        assert reported_for(project) == proposal

    def test_a_derivation_that_misses_the_deadline_is_not_recorded_as_reviewed(
        self, sra_dir, monkeypatch
    ):
        """The customer never saw what a late derivation found, so the save records the earlier
        report they did see, not the late one."""
        import threading
        import time

        from conftest import confirmed

        from sra_agent_core.helpers import resolve_working_dir
        from sra_agent_core.tools import _approved_regions
        from sra_agent_core.tools._approved_regions import combine, reported_for
        from sra_agent_core.tools._proposals import proposal_for
        from sra_agent_core.tools.save_sra_context import save_sra_context

        (sra_dir / "context.json").write_text(
            json.dumps({"interview_answers": {"approved_regions": ["us-east-1"]}})
        )
        project, _ = resolve_working_dir(str(sra_dir.parent))
        earlier = combine(("us-west-2", ("eu-west-1", "us-east-1")), None)
        _approved_regions.remember_reported(project, earlier)
        finished = threading.Event()

        def late(region):
            """Answer, but only after the load has stopped waiting.

            Args:
                region: Unused.

            Returns:
                A governed proposal the load never returns.
            """
            time.sleep(0.3)
            finished.set()
            return combine(("us-west-2", ("ap-south-1", "us-east-1")), None)

        # The real entry point, so whatever it would record on the worker thread is recorded.
        monkeypatch.setattr(_load_context_module, "proposal_for", proposal_for)
        monkeypatch.setattr(_approved_regions, "propose_approved_regions", late)
        # The security tooling account is outstanding here too, and its real derivation reaches
        # AWS. Stubbed, so this test makes no network calls and its timing is only its own.
        monkeypatch.setattr(
            importlib.import_module("sra_agent_core.tools._designated_accounts"),
            "propose_audit_account",
            lambda region: AccountProposal(),
        )
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.05)
        monkeypatch.setattr(_load_context_module, "_DERIVE_GRACE_SECONDS", 0.05)

        began = time.monotonic()
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert time.monotonic() - began < 0.25
        assert "region_drift" not in result["data"]
        assert finished.wait(2), "the late derivation never finished"

        assert reported_for(project) == earlier
        confirmed(save_sra_context)(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=str(sra_dir.parent),
        )
        review = json.loads((sra_dir / "context.json").read_text())["region_review"]
        assert review["regions"] == ["eu-west-1", "us-east-1"]

    def test_a_proposal_that_misses_the_deadline_is_not_put_to_the_customer(
        self, sra_dir, monkeypatch
    ):
        """An outstanding field whose derivation outlives deadline + grace is asked cold, on time,
        while a field whose derivation answered keeps its proposal."""
        import threading
        import time

        from sra_agent_core.tools._approved_regions import combine
        from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH

        finished = threading.Event()

        def derive(path, region, working_directory=""):
            """Answer the security tooling account at once and the regions too late.

            Args:
                path: The field.
                region: Unused.
                working_directory: Unused.

            Returns:
                The proposal for the field, or None for one nothing derives.
            """
            if path == AUDIT_ACCOUNT_PATH:
                return AccountProposal(
                    account_id="111111111111", source="the GuardDuty administrator"
                )
            if path != APPROVED_REGIONS_PATH:
                return None
            time.sleep(0.3)
            finished.set()
            return combine(("us-west-2", ("us-east-1", "us-west-2")), None)

        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))
        monkeypatch.setattr(_load_context_module, "proposal_for", derive)
        monkeypatch.setattr("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.05)
        monkeypatch.setattr(_load_context_module, "_DERIVE_GRACE_SECONDS", 0.05)

        began = time.monotonic()
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        assert time.monotonic() - began < 0.25

        missing = {entry["field"]: entry for entry in result["data"]["missing_fields"]}
        assert missing["security_tooling_account_id"]["proposed"] == "111111111111"
        regions = missing["approved_regions"]
        for key in ("proposed", "proposed_from", "also_in_use"):
            assert key not in regions, key
        # Let the late derivation finish here rather than during a later test.
        assert finished.wait(2)


class TestAHandWrittenAbsentKey:
    """An absent key with no id beside it is answered, as the assessment reads it."""

    @pytest.mark.parametrize("account", DESIGNATED_ACCOUNTS, ids=lambda a: a.id_key)
    def test_it_is_not_asked_again(self, account):
        context = {"organization": {account.absent_key: True}}
        missing = {entry["field"] for entry in _get_missing_interview_fields(context)}
        assert account.id_key not in missing
        assert designation_outcomes(context)[account] == DESIGNATION_ABSENT

    @pytest.mark.parametrize("account", DESIGNATED_ACCOUNTS, ids=lambda a: a.id_key)
    def test_an_absent_key_that_is_not_true_is_still_asked(self, account):
        context = {"organization": {account.absent_key: "yes"}}
        missing = {entry["field"] for entry in _get_missing_interview_fields(context)}
        assert account.id_key in missing


@pytest.mark.parametrize("account", DESIGNATED_ACCOUNTS, ids=lambda a: a.id_key)
def test_a_hand_written_numeric_id_is_recorded(account):
    # Read the way the assessment reads an id, so the two agree on a number typed without quotes.
    context = {"organization": {account.id_key: 123456789012, account.absent_key: True}}
    assert designation_outcomes(context)[account] == DESIGNATION_RECORDED


class TestTheLogArchiveAccountIsProposed:
    """The log archive question carries the account Control Tower or an account's name points to."""

    _CONTROL_TOWER = "the account your AWS Control Tower landing zone uses for centralized logging"

    @staticmethod
    def _entry(result):
        """Find the log archive entry in a load response.

        Args:
            result: The ToolResponse from load_sra_context.

        Returns:
            The entry, or None when the field is not outstanding.
        """
        return next(
            (e for e in result["data"]["missing_fields"] if e["field"] == "log_archive_account_id"),
            None,
        )

    @staticmethod
    def _proposing(monkeypatch, proposal):
        """Answer the log archive field with a proposal, and every other field with nothing.

        Args:
            monkeypatch: The pytest fixture.
            proposal: What the log archive derivation returns.
        """
        monkeypatch.setattr(
            _load_context_module,
            "proposal_for",
            lambda path, region, working_directory="": (
                proposal if path == LOG_ARCHIVE_ACCOUNT_PATH else None
            ),
        )

    def test_the_landing_zone_s_account_is_asked_about_by_id(self, sra_dir, monkeypatch):
        self._proposing(
            monkeypatch, AccountProposal(account_id="111122223333", source=self._CONTROL_TOWER)
        )
        result = load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        entry = self._entry(result)
        assert entry["proposed"] == "111122223333"
        assert entry["proposed_from"] == self._CONTROL_TOWER
        assert entry["description"] == (
            "Is 111122223333 your log archive account? It is the account your AWS Control Tower "
            "landing zone uses for centralized logging. If it isn't, which account is? Give the "
            "12-digit account id."
        )
        assert "proposal_unavailable" not in entry

    def test_a_conflict_puts_the_candidates_before_the_question(self, sra_dir, monkeypatch):
        conflict = (
            "More than one active account has a name that reads as a log archive account: "
            '222222222222 ("log-archive-prod") and 333333333333 ("Log Archive Dev")'
        )
        self._proposing(
            monkeypatch,
            AccountProposal(
                conflict=conflict, conflicting_accounts=("222222222222", "333333333333")
            ),
        )
        entry = self._entry(
            load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        )
        assert entry["proposal_conflict"] == conflict
        assert entry["description"] == (
            f"{conflict}. Which account is designated for log archive? Give the 12-digit "
            "account id."
        )
        assert "proposed" not in entry

    @pytest.mark.parametrize(
        "reason",
        [
            log_archive_unavailable_reason(
                LOG_ARCHIVE_CONTROL_TOWER_NOT_READ, LOG_ARCHIVE_NAMES_UNREADABLE
            ),
            log_archive_unavailable_reason(
                LOG_ARCHIVE_CONTROL_TOWER_NOTHING, LOG_ARCHIVE_NAMES_NOTHING
            ),
        ],
    )
    def test_the_derivation_s_reason_is_reported(self, sra_dir, monkeypatch, reason):
        self._proposing(monkeypatch, AccountProposal(reason=reason))
        entry = self._entry(
            load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        )
        assert entry["proposal_unavailable"] == reason
        # Asked as before.
        assert entry["description"] == FIELDS_BY_PATH[LOG_ARCHIVE_ACCOUNT_PATH].description

    def test_an_empty_proposal_without_a_reason_hedges(self, sra_dir, monkeypatch):
        self._proposing(monkeypatch, AccountProposal())
        entry = self._entry(
            load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        )
        reason = _load_context_module._LOG_ARCHIVE_NOTHING_FOUND_REASON
        assert entry["proposal_unavailable"] == reason
        assert "or the lookups failed" in reason

    def test_a_derivation_that_raises_hedges_rather_than_saying_nothing_matched(
        self, sra_dir, monkeypatch
    ):
        # Through the real router, which turns the exception into an empty proposal.
        from sra_agent_core.tools import _approved_regions, _proposals

        def boom(region):
            """Fail as an unexpected bug would.

            Args:
                region: Unused.

            Raises:
                RuntimeError: Always.
            """
            raise RuntimeError("unexpected")

        designated = importlib.import_module("sra_agent_core.tools._designated_accounts")
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(designated, "propose_audit_account", lambda region: AccountProposal())
        monkeypatch.setattr(designated, "propose_log_archive_account", boom)
        monkeypatch.setattr(
            _approved_regions, "propose_approved_regions", lambda region: RegionsProposal()
        )
        entry = self._entry(
            load_sra_context(working_directory=str(sra_dir.parent), region="us-east-1")
        )
        assert (
            entry["proposal_unavailable"] == _load_context_module._LOG_ARCHIVE_NOTHING_FOUND_REASON
        )

    def test_no_region_says_so(self, sra_dir, monkeypatch):
        monkeypatch.delenv("AWS_REGION", raising=False)
        monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
        entry = self._entry(load_sra_context(working_directory=str(sra_dir.parent)))
        assert entry["proposal_unavailable"] == _load_context_module._NO_REGION_REASON

    def test_a_late_derivation_says_so(self):
        entry = FIELDS_BY_PATH[LOG_ARCHIVE_ACCOUNT_PATH].payload()
        (late,) = _load_context_module._with_proposals(
            [entry], {}, "us-east-1", {LOG_ARCHIVE_ACCOUNT_PATH}
        )
        assert late["proposal_unavailable"] == LOG_ARCHIVE_LATE_REASON

    def test_a_field_nothing_was_asked_to_derive_is_unchanged(self):
        entry = FIELDS_BY_PATH[LOG_ARCHIVE_ACCOUNT_PATH].payload()
        assert _load_context_module._with_proposals([entry], {}, "us-east-1", set()) == [entry]

    def test_the_account_named_as_a_log_archive_reaches_the_question(self, sra_dir, monkeypatch):
        # End to end through the real router and derivation, with only the AWS reads answered here.
        from sra_agent_core.tools import _approved_regions, _proposals

        designated = importlib.import_module("sra_agent_core.tools._designated_accounts")
        monkeypatch.setattr(_load_context_module, "proposal_for", _proposals.proposal_for)
        monkeypatch.setattr(designated, "propose_audit_account", lambda region: AccountProposal())
        monkeypatch.setattr(designated, "propose_log_archive_account", propose_log_archive_account)
        monkeypatch.setattr(
            _approved_regions, "propose_approved_regions", lambda region: RegionsProposal()
        )
        monkeypatch.setattr(_approved_regions, "runs_in_management_account", lambda region: True)
        monkeypatch.setattr(
            _approved_regions,
            "read_landing_zone_manifest",
            lambda region: (_approved_regions.LANDING_ZONE_READ, None),
        )
        monkeypatch.setattr(
            designated,
            "list_organization_accounts",
            lambda region="", max_accounts=0: {
                "status": "success",
                "data": {
                    "accounts": [
                        {
                            "account_id": "111111111111",
                            "name": "acme-audit",
                            "status": "ACTIVE",
                        },
                        {
                            "account_id": "222222222222",
                            "name": "acme-logarchive",
                            "status": "ACTIVE",
                        },
                    ]
                },
            },
        )
        entry = self._entry(
            load_sra_context(
                working_directory=str(sra_dir.parent), workflow="assessment", region="us-east-1"
            )
        )
        assert entry["proposed"] == "222222222222"
        # The name is the account's own, so it is quoted for the labeller to wrap as data.
        assert entry["description"].startswith(
            "Is 222222222222 your log archive account? It is the only active account in your "
            'organization whose name, "\x02acme-logarchive\x03", reads as a log archive account '
            "(a name each account can set for itself)."
        )
