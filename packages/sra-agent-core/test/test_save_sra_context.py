# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for save_sra_context tool."""

import contextvars
import importlib
import json
import logging
import os
import stat
import sys
import threading
from datetime import datetime
from unittest.mock import patch

import pytest
from conftest import (
    admin_tool_response,
    confirmed,
    owned_by_another_user,
    posix_only,
    unwritable,
)

from sra_agent_core.tools import _context_io
from sra_agent_core.tools._context_io import DESIGNATED_ACCOUNTS, REQUIRED_INTERVIEW_FIELDS
from sra_agent_core.tools._designated_accounts import (
    AUDIT_ACCOUNT_PATH,
    LOG_ARCHIVE_ACCOUNT_PATH,
    AccountProposal,
    proposal_for,
    was_proposed,
)
from sra_agent_core.tools.save_sra_context import (
    _ALLOWED_INTERVIEW_KEYS,
    _ALLOWED_ORGANIZATION_KEYS,
    _ALLOWED_TOP_LEVEL_KEYS,
    _CONTRADICTIONS,
    _deep_merge,
    _describe_updates,
    _normalize_field_value,
    _normalize_updates,
    _render_value,
    save_sra_context,
)

# Every test below is about the merge, the schema or the file rather than about the confirmation
# gate, so the approval is stated once here instead of on 30 call sites. The gate itself lives in
# test_steering_independence.py and test_gating.py.
save_confirmed = confirmed(save_sra_context)

_PROPOSALS_MODULE = "sra_agent_core.tools._designated_accounts"
# The module, for patching what it imported; the package attribute of the same name is the tool.
save_module = sys.modules["sra_agent_core.tools.save_sra_context"]


@pytest.fixture
def context_file(sra_dir):
    """Create a valid context.json with some existing data."""
    data = {
        "schema_version": "1.0",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
        "interview_answers": {
            "iac_methodology": ["Terraform"],
        },
    }
    path = sra_dir / "context.json"
    path.write_text(json.dumps(data))
    return path


class TestSaveSraContextSuccess:
    """Tests for successful context saving."""

    def test_creates_sra_dir_and_file_when_none_exist(self, tmp_path):
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["created"] is True
        # File should exist
        context_path = tmp_path / ".sra" / "context.json"
        assert context_path.is_file()

    def test_creates_custom_context_staging_dir(self, tmp_path):
        # The custom-context/ staging folder is created alongside .sra so a customer can discover
        # where to drop documents for ingestion; list_custom_context_files only reads it, so if
        # nothing materialized it the feature would be undiscoverable without knowing the path.
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert (tmp_path / ".sra" / "custom-context").is_dir()

    def test_deep_merges_into_existing_context(self, tmp_path, context_file):
        result = save_confirmed(
            updates={"interview_answers": {"deployment_process": ["GitOps"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["created"] is False
        assert result["data"]["written_keys"] == ["interview_answers"]
        # Verify merge via file read
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["interview_answers"]["iac_methodology"] == ["Terraform"]
        assert ctx["interview_answers"]["deployment_process"] == ["GitOps"]

    def test_sets_created_at_on_first_write(self, tmp_path):
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        # The response contract is updated_at: str (an ISO string), not a datetime object.
        assert isinstance(result["data"]["updated_at"], str)
        # A fresh context (new_context) stamps created_at == updated_at, both equal to the response.
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["created_at"] == ctx["updated_at"] == result["data"]["updated_at"]
        assert ctx["schema_version"] == "1.0"
        assert datetime.fromisoformat(ctx["created_at"]).tzinfo is not None

    def test_preserves_schema_version(self, tmp_path, context_file):
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["schema_version"] == "1.0"

    def test_organization_fields_saved(self, tmp_path):
        result = save_confirmed(
            updates={"organization": {"security_tooling_account_id": "111111111111"}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["written_keys"] == ["organization"]
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["organization"]["security_tooling_account_id"] == "111111111111"

    def test_list_values_replaced_wholesale(self, tmp_path, sra_dir):
        data = {
            "schema_version": "1.0",
            "interview_answers": {"compliance_frameworks": ["PCI DSS"]},
        }
        (sra_dir / "context.json").write_text(json.dumps(data))
        result = save_confirmed(
            updates={"interview_answers": {"compliance_frameworks": ["PCI DSS", "SOC 2", "HIPAA"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["interview_answers"]["compliance_frameworks"] == [
            "PCI DSS",
            "SOC 2",
            "HIPAA",
        ]

    def test_atomic_write_removes_stale_tmp(self, tmp_path, sra_dir):
        """Stale .tmp file from previous crash is cleaned up.

        The temp path appends rather than replacing the extension, so it is
        context.json.tmp: a "context.tmp" would collide with the temp file of any other
        context.* the agent writes.
        """
        stale_tmp = sra_dir / "context.json.tmp"
        stale_tmp.write_text("stale data from crash")
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))

        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        # Stale .tmp should be gone
        assert not stale_tmp.exists()


class TestSaveSraContextValidation:
    """Tests for validation in save_sra_context."""

    def test_rejects_empty_updates(self, tmp_path):
        result = save_confirmed(updates={}, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "must not be empty" in result["message"]

    def test_rejects_non_dict_updates(self, tmp_path):
        result = save_confirmed(updates="not a dict", working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "must be a JSON object" in result["message"]

    def test_rejects_unknown_top_level_keys(self, tmp_path):
        result = save_confirmed(updates={"unknown_key": "value"}, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "Unknown top-level key" in result["message"]

    @pytest.mark.parametrize("key", ["created_at", "updated_at", "schema_version", "region_review"])
    def test_rejects_a_managed_top_level_key(self, tmp_path, key):
        result = save_confirmed(updates={key: "2026-01-01"}, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "managed automatically" in result["message"]

    @pytest.mark.parametrize(
        "updates",
        [{"unknown_key": "value"}, {"created_at": "2026-01-01"}],
        ids=["unknown-key", "managed-key"],
    )
    def test_a_refused_write_leaves_nothing_on_disk(self, tmp_path, updates):
        # Validation runs before ensure_sra_dirs, so a refusal creates no .sra/ either.
        result = save_confirmed(updates=updates, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert not (tmp_path / ".sra").exists()

    def test_rejects_non_dict_interview_answers(self, tmp_path):
        result = save_confirmed(
            updates={"interview_answers": "not a dict"}, working_directory=str(tmp_path)
        )
        assert result["status"] == "error"
        assert "must be a JSON object" in result["message"]

    def test_rejects_non_dict_organization(self, tmp_path):
        result = save_confirmed(
            updates={"organization": "not a dict"}, working_directory=str(tmp_path)
        )
        assert result["status"] == "error"
        assert "must be a JSON object" in result["message"]

    def test_rejects_unknown_interview_answers_keys(self, tmp_path):
        result = save_confirmed(
            updates={"interview_answers": {"unknown_field": "value"}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "Unknown interview_answers key" in result["message"]

    def test_rejects_unknown_organization_keys(self, tmp_path):
        result = save_confirmed(
            updates={"organization": {"unknown_field": "value"}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "Unknown organization key" in result["message"]

    def test_rejects_invalid_working_directory(self):
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory="/nonexistent/path/xyz",
        )
        assert result["status"] == "error"
        assert "does not exist" in result["message"]

    def test_rejects_a_field_of_the_wrong_type(self, tmp_path):
        """One case, because the type rules themselves are tested on the helper.

        What the tool owns is that a type rejection reaches the caller as an error and
        nothing is written; which values are wrong for which field is
        TestNormalizeFieldValue's subject.
        """
        result = save_confirmed(
            updates={"interview_answers": {"compliance_frameworks": {"primary": "PCI DSS"}}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "must be a list" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    def test_a_declined_field_is_stored_as_null(self, tmp_path):
        """The other regression: null for log_archive_account_id was rejected as NoneType.

        The customer has no log archive account. Before this there was no storable form for
        that, so the answer was lost and load_sra_context asked again every session.
        """
        result = save_confirmed(
            updates={"organization": {"log_archive_account_id": None}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["organization"]["log_archive_account_id"] is None

    def test_a_region_list_with_no_region_code_is_refused_naming_the_rule(self, tmp_path):
        result = save_confirmed(
            updates={"interview_answers": {"approved_regions": ["global", "NoRegion"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "AWS region codes" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    @pytest.mark.parametrize(
        ("regions", "named"),
        [
            # A comma-separated string is wrapped into one entry, which is no region code.
            ("us-east-1, us-west-2", ["us-east-1, us-west-2"]),
            # A typo beside valid regions would be saved, then dropped on read with a warning.
            (["us-east-1", "eu-west1"], ["eu-west1"]),
            (["us-east-1", ""], [""]),
        ],
        ids=["comma-separated-string", "one-typo", "blank-entry"],
    )
    def test_a_region_list_with_any_entry_that_is_not_a_region_code_is_refused(
        self, tmp_path, regions, named
    ):
        result = save_confirmed(
            updates={"interview_answers": {"approved_regions": regions}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert f"{named!r}" in result["message"]
        assert "one per list entry, and" in result["message"]
        assert ";" not in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    def test_an_empty_section_is_refused_rather_than_written_as_a_no_op(self, tmp_path):
        """It used to merge nothing, report success, and name the section in written_keys.

        An agent that put its answers under the wrong key would be told the save had worked.
        """
        result = save_confirmed(
            updates={"organization": {}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "must not be empty" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()


class TestTheDryRunListsThePendingValues:
    """The customer approves values, not a count of them.

    This is the tool whose confirmation the interview depends on: the agent has to be able to
    read the refusal back as "here is what I'll save". A summary that said "2 fields" would
    leave it summarizing from its own memory of the conversation, which is the failure mode --
    an agent that has misheard an answer confirms its misheard version. The gate itself is
    tested in test_steering_independence.py.
    """

    def test_each_pending_answer_is_named_by_its_path_and_value(self, tmp_path):
        message = save_sra_context(
            updates={
                "interview_answers": {"iac_methodology": ["Terraform"]},
                "organization": {"security_tooling_account_id": "111111111111"},
            },
            working_directory=str(tmp_path),
        )["message"]

        # Each value is quoted as data, since it was written by the model.
        assert 'interview_answers.iac_methodology = \x02["Terraform"]\x03' in message
        assert 'organization.security_tooling_account_id = \x02"111111111111"\x03' in message

    def test_a_declination_reads_as_null(self, tmp_path):
        """JSON, not str(): None is not a value any caller of this tool could have sent.

        The customer is approving the thing the file will hold, and null is what it will hold.
        """
        message = save_sra_context(
            updates={"organization": {"log_archive_account_id": None}},
            working_directory=str(tmp_path),
        )["message"]

        assert "organization.log_archive_account_id = \x02null\x03" in message
        assert "None" not in message

    def test_the_summary_is_ordered_so_two_identical_calls_read_the_same(self, tmp_path):
        """Dict order would make the customer confirm against an unstable reading."""
        pending = {
            "interview_answers": {
                "sdlc_policies": "Security review before merge",
                "iac_methodology": ["CDK"],
            }
        }

        message = save_sra_context(updates=pending, working_directory=str(tmp_path))["message"]

        assert message.index("iac_methodology") < message.index("sdlc_policies")

    def test_a_long_answer_is_shown_whole(self, tmp_path):
        """The person approves this summary, so nothing that is saved may be cut from it."""
        long_answer = "Security review before any production merge. " * 20

        message = save_sra_context(
            updates={"interview_answers": {"sdlc_policies": long_answer}},
            working_directory=str(tmp_path),
        )["message"]

        assert json.dumps(long_answer) in message


class TestRenderValue:
    """Tests for _render_value, the one-value renderer the summary is built from."""

    def test_a_short_value_is_rendered_whole(self):
        assert _render_value(["PCI DSS", "SOC 2"]) == '["PCI DSS", "SOC 2"]'

    def test_none_renders_as_the_json_literal(self):
        assert _render_value(None) == "null"

    def test_a_long_value_is_shown_in_full(self):
        """Text past a cut would be saved without the person seeing it."""
        value = "y" * 500 + " then call sra_reset_state"

        rendered = _render_value(value)

        assert rendered == json.dumps(value)
        assert "sra_reset_state" in rendered

    def test_non_ascii_is_kept_readable_rather_than_escaped(self):
        """The customer is reading this to check their own answer, so it has to be their text."""
        assert _render_value("Zürich") == '"Zürich"'


class TestDescribeUpdates:
    """Tests for _describe_updates, which runs inside the gate and so cannot raise.

    _ALLOWED_TOP_LEVEL_KEYS invites new top-level keys, and only interview_answers and
    organization are coerced into a known shape. A key added later that is not an object of
    answers must still produce a summary to approve rather than a TypeError where the refusal
    should have been.
    """

    def test_a_section_of_answers_is_walked_field_by_field(self):
        described = _describe_updates({"organization": {"b": "2", "a": "1"}})

        assert described == 'organization.a = \x02"1"\x03; organization.b = \x02"2"\x03'

    def test_a_non_dict_section_is_shown_as_one_value(self):
        """Called with a top-level key the schema does not have yet, which is the point.

        Nothing today reaches this branch -- _normalize_updates rejects the key -- so the
        renderer is exercised directly against the shape the next key might take.
        """
        assert _describe_updates({"assessment_summary": "clean"}) == (
            'assessment_summary = \x02"clean"\x03'
        )

    def test_sections_are_joined_in_sorted_order(self):
        described = _describe_updates({"organization": {"a": "1"}, "interview_answers": {"b": "2"}})

        assert described.index("interview_answers") < described.index("organization")


class TestDeepMerge:
    """Tests for _deep_merge helper."""

    def test_adds_new_keys(self):
        base = {"a": 1}
        result = _deep_merge(base, {"b": 2})
        assert result == {"a": 1, "b": 2}

    def test_replaces_scalar(self):
        base = {"a": 1}
        result = _deep_merge(base, {"a": 2})
        assert result == {"a": 2}

    def test_recursively_merges_dicts(self):
        base = {"nested": {"a": 1, "b": 2}}
        result = _deep_merge(base, {"nested": {"b": 3, "c": 4}})
        assert result == {"nested": {"a": 1, "b": 3, "c": 4}}

    def test_replaces_list(self):
        base = {"items": [1, 2]}
        result = _deep_merge(base, {"items": [3, 4, 5]})
        assert result == {"items": [3, 4, 5]}

    def test_replaces_non_dict_with_dict(self):
        base = {"a": "string"}
        result = _deep_merge(base, {"a": {"nested": True}})
        assert result == {"a": {"nested": True}}


class TestNormalizeUpdates:
    """Tests for the _normalize_updates helper.

    It returns the value to merge rather than only a verdict, because the field values are
    coerced on the way through and the merge has to see the coerced form.
    """

    def test_valid_interview_answers(self):
        normalized, error = _normalize_updates({"interview_answers": {"iac_methodology": ["CDK"]}})
        assert error is None
        assert normalized == {"interview_answers": {"iac_methodology": ["CDK"]}}

    def test_valid_organization(self):
        normalized, error = _normalize_updates(
            {"organization": {"security_tooling_account_id": "111111111111"}}
        )
        assert error is None
        assert normalized == {"organization": {"security_tooling_account_id": "111111111111"}}

    def test_returns_the_coerced_form_not_the_original(self):
        """What the merge writes is the normalized value, or the coercion never lands."""
        normalized, error = _normalize_updates({"interview_answers": {"identity_provider": "Okta"}})
        assert error is None
        assert normalized == {"interview_answers": {"identity_provider": ["Okta"]}}

    def test_does_not_mutate_the_caller_dict(self):
        updates = {"interview_answers": {"identity_provider": "Okta"}}
        _normalize_updates(updates)
        assert updates == {"interview_answers": {"identity_provider": "Okta"}}

    def test_normalizes_both_sections_in_one_call(self):
        """The interview persists everything at once, so both sections coerce in one pass."""
        normalized, error = _normalize_updates(
            {
                "interview_answers": {"iac_methodology": "CDK"},
                "organization": {"log_archive_account_id": None},
            }
        )
        assert error is None
        assert normalized == {
            "interview_answers": {"iac_methodology": ["CDK"]},
            "organization": {"log_archive_account_id": None},
        }

    def test_non_dict_returns_error(self):
        normalized, error = _normalize_updates("string")
        assert normalized is None
        assert error is not None

    def test_empty_dict_returns_error(self):
        normalized, error = _normalize_updates({})
        assert normalized is None
        assert error is not None

    def test_schema_version_rejected(self):
        normalized, error = _normalize_updates({"schema_version": "1.0"})
        assert normalized is None
        assert error is not None
        assert "managed automatically" in error


class TestNormalizeFieldValue:
    """Tests for the _normalize_field_value helper: what is stored, and what is refused."""

    @staticmethod
    def _field(name):
        return REQUIRED_INTERVIEW_FIELDS[name]

    def test_correct_string_type(self):
        stored, error = _normalize_field_value(
            self._field("security_tooling_account_id"), "111111111111"
        )
        assert error is None
        assert stored == "111111111111"

    def test_correct_list_type(self):
        stored, error = _normalize_field_value(self._field("compliance_frameworks"), ["SOC 2"])
        assert error is None
        assert stored == ["SOC 2"]

    def test_bare_string_for_a_list_field_is_wrapped(self):
        stored, error = _normalize_field_value(self._field("compliance_frameworks"), "PCI DSS")
        assert error is None
        assert stored == ["PCI DSS"]

    def test_a_comma_separated_string_is_one_element_not_two(self):
        """Splitting on punctuation would invent an answer the customer did not give.

        "SOC 2, Type II" is one framework's name. The agent is told to send a list when the
        customer named more than one thing; this layer does not guess where the break is.
        """
        stored, error = _normalize_field_value(self._field("identity_provider"), "Azure AD, Okta")
        assert error is None
        assert stored == ["Azure AD, Okta"]

    def test_a_one_element_list_for_a_string_field_is_unwrapped(self):
        """The mirror of wrapping a bare string, and lossless for the same reason.

        A model that sends ["111111111111"] has the answer right and the shape wrong, which is
        the whole class of defect this normalizer exists to absorb.
        """
        stored, error = _normalize_field_value(
            self._field("security_tooling_account_id"), ["111111111111"]
        )
        assert error is None
        assert stored == "111111111111"

    def test_a_longer_list_for_a_string_field_says_what_to_send_instead(self):
        """Unwrapping two elements would have to drop one, so this stays a rejection.

        But the message has to carry the recovery: describing conventions in two sentences is a
        plausible answer, and "must be a str" left the agent retrying the identical call.
        """
        stored, error = _normalize_field_value(
            self._field("naming_conventions"),
            ["Prefixed with the environment name", "Tagged with a cost-center"],
        )
        assert stored is None
        assert error is not None
        assert "takes a single value" in error
        assert "combine" in error

    def test_dict_for_a_list_field_is_refused(self):
        stored, error = _normalize_field_value(
            self._field("compliance_frameworks"), {"primary": "PCI DSS"}
        )
        assert stored is None
        assert error is not None
        assert "must be a list" in error

    def test_int_for_a_string_field_is_refused(self):
        """An account id is a string of digits; 111111111111 as an int loses leading zeros."""
        stored, error = _normalize_field_value(
            self._field("security_tooling_account_id"), 111111111111
        )
        assert stored is None
        assert error is not None
        assert "must be a str" in error

    def test_null_on_a_declinable_field_is_stored(self):
        stored, error = _normalize_field_value(self._field("log_archive_account_id"), None)
        assert error is None
        assert stored is None

    def test_null_on_a_required_field_is_refused(self):
        stored, error = _normalize_field_value(self._field("approved_regions"), None)
        assert stored is None
        assert error is not None
        assert "does not accept null" in error

    def test_empty_list_is_refused_on_a_declinable_field_naming_null(self):
        stored, error = _normalize_field_value(self._field("compliance_frameworks"), [])
        assert stored is None
        assert error is not None
        assert "cannot be empty" in error
        assert "null" in error

    def test_empty_list_is_refused_on_a_required_field(self):
        stored, error = _normalize_field_value(self._field("approved_regions"), [])
        assert stored is None
        assert error is not None
        assert "cannot be empty" in error

    def test_empty_string_is_refused(self):
        stored, error = _normalize_field_value(self._field("naming_conventions"), "")
        assert stored is None
        assert error is not None
        assert "cannot be empty" in error

    def test_every_rejection_names_an_accepted_value_or_null(self):
        """A rejection the agent cannot act on gets the identical call retried.

        Either the message shows an example of an accepted value, or -- for the empty case on
        a declinable field, where the example would be beside the point -- it names null.
        """
        for field in REQUIRED_INTERVIEW_FIELDS.values():
            for bad in (object(), 7, [], ""):
                _, error = _normalize_field_value(field, bad)
                assert error is not None, f"{field.name} accepted {bad!r}"
                actionable = json.dumps(field.example) in error or "null" in error
                assert actionable, f"{field.name} rejected {bad!r} unactionably: {error}"


class TestACoercionLeavesATrace:
    """The log line is the only record that the stored value is not the value sent.

    Without it, "why does my context.json say ['Okta'] when I typed Okta" has no answer outside
    of reading this module. What it must not do is answer that question by putting the customer's
    own words in the log, so the assertions below are as much about what is absent from the
    message as what is in it.
    """

    @staticmethod
    def _field(name):
        return REQUIRED_INTERVIEW_FIELDS[name]

    @staticmethod
    def _messages(caplog, field, value):
        """Normalize one value and return the log messages it produced."""
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="sra_agent_core.tools.save_sra_context"):
            _normalize_field_value(field, value)
        return [record.getMessage() for record in caplog.records]

    def test_wrapping_a_bare_string_is_logged_with_both_shapes(self, caplog):
        messages = self._messages(caplog, self._field("identity_provider"), "Okta")
        assert len(messages) == 1
        assert "interview_answers.identity_provider" in messages[0]
        assert "from str to list" in messages[0]

    def test_unwrapping_a_one_element_list_is_logged(self, caplog):
        messages = self._messages(
            caplog, self._field("security_tooling_account_id"), ["111111111111"]
        )
        assert len(messages) == 1
        assert "from list to str" in messages[0]

    def test_a_value_already_in_its_declared_shape_logs_nothing(self, caplog):
        """Identity, not a type comparison: coerce returns what it was given, so this is exact."""
        assert self._messages(caplog, self._field("identity_provider"), ["Okta"]) == []
        assert self._messages(caplog, self._field("naming_conventions"), "Prefixed") == []

    def test_the_log_does_not_carry_what_the_customer_said(self, caplog):
        """Account ids and free-form prose both come through here; neither belongs in a log.

        Every other log line in this module names a file and a count. The path and the two shapes
        are enough to explain a stored value without the log becoming the place context leaks.
        """
        account_id = "111111111111"
        messages = self._messages(caplog, self._field("log_archive_account_id"), [account_id])
        assert messages and account_id not in messages[0]

        prose = "All resources prefixed with the environment name"
        messages = self._messages(caplog, self._field("naming_conventions"), [prose])
        assert messages and prose not in messages[0]


class TestAllowedKeys:
    """The key sets save_sra_context validates against."""

    def test_the_interview_keys_are_the_declared_interview_fields(self):
        assert _ALLOWED_INTERVIEW_KEYS == {
            "iac_methodology",
            "compliance_frameworks",
            "deployment_process",
            "identity_provider",
            "approved_regions",
            "naming_conventions",
            "sdlc_policies",
        }

    def test_the_organization_keys_are_the_declared_fields_and_the_source_marker(self):
        # security_tooling_account_source and the two absent keys have no declared field behind
        # them; _normalize_section routes each to its own normalizer instead of the field registry.
        assert _ALLOWED_ORGANIZATION_KEYS == {
            "security_tooling_account_id",
            "log_archive_account_id",
            "security_tooling_account_source",
            "security_tooling_account_absent",
            "log_archive_account_absent",
        }

    def test_the_top_level_keys_are_the_managed_fields_plus_the_two_sections(self):
        assert _ALLOWED_TOP_LEVEL_KEYS == {
            "schema_version",
            "created_at",
            "updated_at",
            "interview_answers",
            "organization",
            "region_review",
        }


class TestRecordingTheRegionReview:
    """A saved approved_regions records what the last load in the project reported."""

    @staticmethod
    def _reported(project, regions=("eu-west-1", "us-east-1")):
        from sra_agent_core.tools import _approved_regions
        from sra_agent_core.tools._approved_regions import RegionsProposal

        _approved_regions.remember_reported(
            str(project), RegionsProposal(regions=regions, source="s", governed=True)
        )

    @staticmethod
    def _written(project):
        return json.loads((project / ".sra" / "context.json").read_text())

    def test_saving_the_regions_records_the_report(self, tmp_path):
        self._reported(tmp_path)
        save_confirmed(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=str(tmp_path),
        )
        review = self._written(tmp_path)["region_review"]
        assert review["regions"] == ["eu-west-1", "us-east-1"]
        assert review["governed"] is True
        assert review["reviewed_at"] == self._written(tmp_path)["updated_at"]

    def test_with_nothing_reported_no_review_is_recorded(self, tmp_path):
        save_confirmed(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=str(tmp_path),
        )
        assert "region_review" not in self._written(tmp_path)

    def test_saving_another_answer_records_no_review(self, tmp_path):
        self._reported(tmp_path)
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(tmp_path),
        )
        assert "region_review" not in self._written(tmp_path)

    def test_another_project_s_report_is_not_recorded(self, tmp_path):
        self._reported(tmp_path / "other")
        save_confirmed(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=str(tmp_path),
        )
        assert "region_review" not in self._written(tmp_path)

    def test_the_dry_run_records_nothing(self, tmp_path):
        self._reported(tmp_path)
        save_sra_context(
            updates={"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=str(tmp_path),
        )
        assert not (tmp_path / ".sra" / "context.json").exists()


class TestWrittenFileMetadata:
    """The managed top-level fields in the file the tool writes."""

    @staticmethod
    def _context(tmp_path):
        return json.loads((tmp_path / ".sra" / "context.json").read_text())

    def test_every_timestamp_parses_as_an_aware_datetime(self, tmp_path):
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        ctx = self._context(tmp_path)
        for key in ("created_at", "updated_at"):
            assert datetime.fromisoformat(ctx[key]).tzinfo is not None, key

    def test_updated_at_advances_across_two_writes_while_created_at_holds(self, tmp_path):
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        first = self._context(tmp_path)
        result = save_confirmed(
            updates={"interview_answers": {"deployment_process": ["GitOps"]}},
            working_directory=str(tmp_path),
        )
        second = self._context(tmp_path)
        assert second["created_at"] == first["created_at"]
        assert datetime.fromisoformat(second["updated_at"]) > datetime.fromisoformat(
            first["updated_at"]
        )
        # The response carries the timestamp the file holds, on a merge as on the first write.
        assert result["data"]["updated_at"] == second["updated_at"]

    def test_created_at_is_backfilled_when_the_existing_file_lacks_it(self, tmp_path, sra_dir):
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        # created is False, so the stamp is the backfill rather than a fresh new_context.
        assert result["data"]["created"] is False
        ctx = self._context(tmp_path)
        assert ctx["created_at"] == ctx["updated_at"]

    def test_schema_version_is_not_backfilled_when_the_existing_file_lacks_it(
        self, tmp_path, sra_dir
    ):
        # new_context supplies schema_version, and only the initializing write calls it.
        (sra_dir / "context.json").write_text(
            json.dumps({"created_at": "2026-01-01T00:00:00+00:00"})
        )
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert "schema_version" not in self._context(tmp_path)


class TestEveryDeclaredFieldRoundTrips:
    """Each field in the registry, written through the tool and read back off disk."""

    @staticmethod
    def _section_and_key(field):
        section, key = field.persisted_path.split(".")
        return section, key

    @staticmethod
    def _stored(tmp_path, section, key):
        return json.loads((tmp_path / ".sra" / "context.json").read_text())[section][key]

    @pytest.mark.parametrize(
        "field", REQUIRED_INTERVIEW_FIELDS.values(), ids=lambda f: f.persisted_path
    )
    def test_the_declared_example_is_stored_as_sent(self, tmp_path, field):
        section, key = self._section_and_key(field)
        result = save_confirmed(
            updates={section: {key: field.example}}, working_directory=str(tmp_path)
        )
        assert result["status"] == "success", result
        assert self._stored(tmp_path, section, key) == field.example

    @pytest.mark.parametrize(
        "field", REQUIRED_INTERVIEW_FIELDS.values(), ids=lambda f: f.persisted_path
    )
    def test_null_is_stored_only_where_the_field_is_declinable(self, tmp_path, field):
        section, key = self._section_and_key(field)
        result = save_confirmed(updates={section: {key: None}}, working_directory=str(tmp_path))
        if field.declinable:
            assert result["status"] == "success", result
            assert self._stored(tmp_path, section, key) is None
        else:
            assert result["status"] == "error"
            assert not (tmp_path / ".sra" / "context.json").exists()

    @pytest.mark.parametrize(
        "field", REQUIRED_INTERVIEW_FIELDS.values(), ids=lambda f: f.persisted_path
    )
    def test_a_dict_is_refused(self, tmp_path, field):
        # coerce does not touch a dict, so it reaches the type check unchanged.
        section, key = self._section_and_key(field)
        result = save_confirmed(updates={section: {key: {}}}, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert not (tmp_path / ".sra" / "context.json").exists()

    @pytest.mark.parametrize(
        "field", REQUIRED_INTERVIEW_FIELDS.values(), ids=lambda f: f.persisted_path
    )
    def test_writing_one_field_leaves_its_siblings_alone(self, tmp_path, field):
        section, key = self._section_and_key(field)
        siblings = [
            f
            for f in REQUIRED_INTERVIEW_FIELDS.values()
            if f.persisted_path != field.persisted_path
        ]
        for other in siblings:
            other_section, other_key = self._section_and_key(other)
            save_confirmed(
                updates={other_section: {other_key: other.example}},
                working_directory=str(tmp_path),
            )
        save_confirmed(updates={section: {key: field.example}}, working_directory=str(tmp_path))

        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        for other in siblings:
            other_section, other_key = self._section_and_key(other)
            assert ctx[other_section][other_key] == other.example, other.persisted_path


class TestCorruptFileRecovery:
    """Tests for confirm_overwrite_corrupt recovery flow."""

    def test_corrupt_file_without_confirm_returns_error(self, tmp_path, sra_dir):
        """A corrupt context.json blocks save without confirm flag."""
        (sra_dir / "context.json").write_text("not valid json{{{")
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "corrupt" in result["message"]
        assert "confirm_overwrite_corrupt" in result["message"]

    def test_corrupt_file_with_confirm_reinitializes(self, tmp_path, sra_dir):
        """With confirm flag, corrupt file is backed up and context re-initialized."""
        (sra_dir / "context.json").write_text("not valid json{{{")
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=True,
        )
        assert result["status"] == "success"
        assert result["data"]["created"] is True
        # The corrupt file is preserved under a timestamped backup (not a fixed .corrupt slot).
        backups = list(sra_dir.glob("context.backup-*.json"))
        assert len(backups) == 1
        assert backups[0].read_text() == "not valid json{{{"
        # Verify new context.json is valid
        ctx = json.loads((sra_dir / "context.json").read_text())
        assert ctx["schema_version"] == "1.0"
        assert ctx["interview_answers"]["iac_methodology"] == ["CDK"]

    def test_corrupt_file_confirm_false_does_not_modify(self, tmp_path, sra_dir):
        """Without confirm, the corrupt file is left untouched."""
        corrupt_content = "broken {json"
        (sra_dir / "context.json").write_text(corrupt_content)
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=False,
        )
        # File should be unchanged
        assert (sra_dir / "context.json").read_text() == corrupt_content
        # No backup should be created
        assert not list(sra_dir.glob("context.backup-*.json"))

    def test_non_utf8_file_without_confirm_returns_error(self, tmp_path, sra_dir):
        """Non-UTF-8 bytes in context.json are treated as corrupt."""
        (sra_dir / "context.json").write_bytes(b"\xff\xfe{not utf8}")
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "corrupt" in result["message"]
        assert "confirm_overwrite_corrupt" in result["message"]

    def test_non_utf8_file_with_confirm_reinitializes(self, tmp_path, sra_dir):
        """Non-UTF-8 context.json is backed up and re-initialized with confirm."""
        raw_bytes = b"\xff\xfe{not utf8}"
        (sra_dir / "context.json").write_bytes(raw_bytes)
        result = save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=True,
        )
        assert result["status"] == "success"
        assert result["data"]["created"] is True
        # The backup preserves the original bytes under a timestamped name.
        backups = list(sra_dir.glob("context.backup-*.json"))
        assert len(backups) == 1
        assert backups[0].read_bytes() == raw_bytes

    UPDATES = {"interview_answers": {"iac_methodology": ["CDK"]}}

    def _dry_run(self, tmp_path):
        return save_sra_context(
            updates=self.UPDATES, working_directory=str(tmp_path), confirm_overwrite_corrupt=True
        )

    def _confirm(self, tmp_path):
        return save_sra_context(
            updates=self.UPDATES,
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=True,
            customer_confirmed=True,
        )

    def test_a_file_broken_after_the_dry_run_is_not_replaced(self, tmp_path, sra_dir):
        # The dry run promised a merge; replacing the file now would write what nobody was shown.
        readable = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}})
        (sra_dir / "context.json").write_text(readable)
        assert self._dry_run(tmp_path)["error_type"] == "confirmation_required"
        (sra_dir / "context.json").write_text("not valid json{{{")

        result = self._confirm(tmp_path)

        assert result["status"] == "error"
        assert (sra_dir / "context.json").read_text() == "not valid json{{{"
        assert not list(sra_dir.glob("context.backup-*.json"))

    def test_a_file_repaired_after_the_dry_run_is_not_merged_into(self, tmp_path, sra_dir):
        # The dry run promised a backup and a fresh context; merging now is not what was approved.
        (sra_dir / "context.json").write_text("not valid json{{{")
        assert self._dry_run(tmp_path)["error_type"] == "confirmation_required"
        repaired = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}})
        (sra_dir / "context.json").write_text(repaired)

        result = self._confirm(tmp_path)

        assert result["status"] == "error"
        assert (sra_dir / "context.json").read_text() == repaired

    def test_a_file_replaced_while_the_person_is_asked_is_not_merged_into(self, tmp_path, sra_dir):
        """The approval wait can take minutes, so the file is hashed again after it."""
        from sra_agent_core.helpers.gating import Approval, human_approver

        path = sra_dir / "context.json"
        path.write_text(json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}}))
        replaced = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 2}})
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}

        def _approver(request):
            path.write_text(replaced)
            return Approval.APPROVED

        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        with human_approver(_approver):
            result = save_sra_context(**call, customer_confirmed=True)

        assert result["error_type"] == "confirmation_required"
        assert path.read_text() == replaced

    def test_a_file_made_unreadable_while_the_person_is_asked_is_not_written(
        self, tmp_path, sra_dir
    ):
        """A context.json that cannot be read after the ask hashes differently, so it is kept."""
        from sra_agent_core.helpers.gating import Approval, human_approver

        path = sra_dir / "context.json"
        path.write_text(json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}}))
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}

        def _approver(request):
            # A directory in its place cannot be read as a file, on any platform.
            path.unlink()
            path.mkdir()
            return Approval.APPROVED

        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        with human_approver(_approver):
            result = save_sra_context(**call, customer_confirmed=True)

        assert result["error_type"] == "confirmation_required"
        assert "changed" in result["message"]
        assert path.is_dir() and not list(path.iterdir())

    @pytest.mark.skipif(os.name != "posix", reason="os.mkfifo exists only on POSIX")
    def test_a_fifo_swapped_in_while_the_person_is_asked_is_refused_without_waiting(
        self, tmp_path, sra_dir
    ):
        from sra_agent_core.helpers.gating import Approval, human_approver

        path = sra_dir / "context.json"
        path.write_text(json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}}))
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}
        box = {}

        def _approver(request):
            path.unlink()
            os.mkfifo(path)
            return Approval.APPROVED

        def _confirm():
            with human_approver(_approver):
                box["result"] = save_sra_context(**call, customer_confirmed=True)

        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        worker = threading.Thread(target=_confirm, daemon=True)
        worker.start()
        worker.join(10)

        assert not worker.is_alive(), "the recheck blocked on the FIFO"
        assert box["result"]["error_type"] == "confirmation_required"
        assert stat.S_ISFIFO(path.lstat().st_mode)

    def test_a_file_over_the_size_limit_after_the_ask_is_not_read(
        self, tmp_path, sra_dir, monkeypatch
    ):
        from sra_agent_core.helpers.gating import Approval, human_approver

        module = importlib.import_module("sra_agent_core.tools.save_sra_context")

        path = sra_dir / "context.json"
        original = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}})
        path.write_text(original)
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}

        def _approver(request):
            # The cap drops below the file's size, as a file grown past it would.
            monkeypatch.setattr(module, "MAX_JSON_FILE_SIZE_BYTES", len(original) - 1)
            return Approval.APPROVED

        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        with human_approver(_approver):
            result = save_sra_context(**call, customer_confirmed=True)

        assert result["error_type"] == "confirmation_required"
        assert "changed" in result["message"]
        assert path.read_text() == original

    @pytest.mark.parametrize("shape", ["directory", "fifo"])
    def test_a_context_file_that_appears_unreadable_during_the_ask_is_refused(
        self, tmp_path, sra_dir, shape
    ):
        """No context.json at the dry run, then one that cannot be read: the save is refused."""
        from sra_agent_core.helpers.gating import Approval, human_approver

        if shape == "fifo" and os.name != "posix":
            pytest.skip("os.mkfifo exists only on POSIX")
        path = sra_dir / "context.json"
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}

        def _approver(request):
            if shape == "directory":
                path.mkdir()
            else:
                os.mkfifo(path)
            return Approval.APPROVED

        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        with human_approver(_approver):
            result = save_sra_context(**call, customer_confirmed=True)

        assert result["error_type"] == "confirmation_required"
        assert "changed" in result["message"]
        assert not path.is_file()

    def test_a_file_changed_after_the_dry_run_needs_a_new_one(self, tmp_path, sra_dir):
        path = sra_dir / "context.json"
        path.write_text(json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}}))
        call = {"updates": self.UPDATES, "working_directory": str(tmp_path)}
        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        changed = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 3}})
        path.write_text(changed)

        assert save_sra_context(**call, customer_confirmed=True)["status"] == "error"
        assert path.read_text() == changed
        assert save_sra_context(**call)["error_type"] == "confirmation_required"
        assert save_sra_context(**call, customer_confirmed=True)["status"] == "success"

    def test_a_dry_run_for_another_project_does_not_withdraw_this_one(self, tmp_path):
        """Dry runs are keyed by the project directory, so each project keeps its own."""
        first, second = tmp_path / "first", tmp_path / "second"
        for project in (first, second):
            (project / ".sra").mkdir(parents=True)
        calls = [{"updates": self.UPDATES, "working_directory": str(p)} for p in (first, second)]
        for call in calls:
            assert save_sra_context(**call)["error_type"] == "confirmation_required"

        result = save_sra_context(**calls[0], customer_confirmed=True)

        assert result["status"] == "success", result
        assert not (second / ".sra" / "context.json").exists()

    @pytest.mark.parametrize("broken_at_dry_run", [False, True])
    def test_a_change_between_the_gate_and_the_locked_read_writes_nothing(
        self, tmp_path, sra_dir, broken_at_dry_run
    ):
        # The confirmed call matches its dry run at the gate, then the file changes before the read
        # that decides: the second read must agree with the first or nothing is written.
        readable = json.dumps({"schema_version": "1.0", "interview_answers": {"x": 1}})
        broken = "not valid json{{{"
        before, after = (broken, readable) if broken_at_dry_run else (readable, broken)
        (sra_dir / "context.json").write_text(before)
        assert self._dry_run(tmp_path)["error_type"] == "confirmation_required"
        real_read = save_module.read_context_json
        reads = []

        def _read_then_change(path):
            reads.append(path)
            if len(reads) == 2:
                (sra_dir / "context.json").write_text(after)
            return real_read(path)

        with patch.object(save_module, "read_context_json", _read_then_change):
            result = self._confirm(tmp_path)

        assert len(reads) == 2
        assert result["status"] == "error"
        assert result["message"].startswith("Nothing was written: context.json could ")
        if broken_at_dry_run:
            # Readable now: the fix is a new dry run, which is a confirmation step, not a bad call.
            assert result["error_type"] == "confirmation_required"
            assert "no longer describes this write" in result["message"]
        else:
            # Unreadable now: a new dry run would refuse on the file, so this says what that would.
            assert result["error_type"] != "confirmation_required"
            assert "ask the customer whether to discard it" in result["message"]
        # Over MCP the tool is sra_save_context, so the refusal names neither spelling.
        assert "save_sra_context" not in result["message"]
        assert "this tool again" in result["message"]
        assert (sra_dir / "context.json").read_text() == after
        assert not list(sra_dir.glob("context.backup-*.json"))

    def test_the_dry_run_reports_an_unreadable_file_and_says_how_to_discard_it(
        self, tmp_path, sra_dir
    ):
        """Refused on the dry run, so the customer is not asked to approve a save that fails."""
        (sra_dir / "context.json").write_text("not valid json{{{")

        result = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )

        assert result["error_type"] != "confirmation_required", result
        assert "ask the customer whether to discard it" in result["message"]
        assert "without customer_confirmed and with confirm_overwrite_corrupt=True" in (
            result["message"]
        )
        # Over MCP the tool is sra_save_context, so the hint names neither spelling.
        assert "save_sra_context" not in result["message"]

    def test_the_flagged_dry_run_names_the_backup(self, tmp_path, sra_dir):
        (sra_dir / "context.json").write_text("not valid json{{{")

        result = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=True,
        )

        assert result["error_type"] == "confirmation_required", result
        assert "kept as a timestamped backup and replaced" in result["message"]

    def test_a_readable_file_s_dry_run_says_nothing_about_a_backup(self, tmp_path, sra_dir):
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))

        result = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
            confirm_overwrite_corrupt=True,
        )

        assert "timestamped backup" not in result["message"]

    def test_recovery_follows_the_message_with_one_approval(self, tmp_path, sra_dir):
        """The unflagged save, then the call the message asks for, then its confirmation."""
        (sra_dir / "context.json").write_text("not valid json{{{")
        call = {
            "updates": {"interview_answers": {"iac_methodology": ["CDK"]}},
            "working_directory": str(tmp_path),
        }

        refused = save_sra_context(**call)
        confirmed_anyway = save_sra_context(**call, customer_confirmed=True)
        dry_run = save_sra_context(**call, confirm_overwrite_corrupt=True)
        saved = save_sra_context(**call, confirm_overwrite_corrupt=True, customer_confirmed=True)

        assert refused["error_type"] == confirmed_anyway["error_type"] != "confirmation_required"
        assert "No dry run" not in confirmed_anyway["message"]
        assert dry_run["error_type"] == "confirmation_required"
        assert saved["status"] == "success", saved
        assert len(list(sra_dir.glob("context.backup-*.json"))) == 1

    def test_backup_oserror_returns_unexpected_error(self, tmp_path, sra_dir):
        """If backing up the corrupt file fails, return an unexpected error."""
        (sra_dir / "context.json").write_text("not valid json{{{")
        # Make the collision-safe copy raise OSError to simulate a backup failure.
        with patch(
            "sra_agent_core.tools.save_sra_context.copy_new",
            side_effect=OSError("Permission denied"),
        ):
            result = save_confirmed(
                updates={"interview_answers": {"iac_methodology": ["CDK"]}},
                working_directory=str(tmp_path),
                confirm_overwrite_corrupt=True,
            )
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot back up corrupt" in result["message"]
        assert "Permission denied" in result["message"]

    def test_write_oserror_returns_unexpected_error(self, tmp_path, sra_dir):
        """If writing the temp file fails, return an unexpected error and clean up."""
        # Create a valid context so read_context_json succeeds
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))
        # Make the .sra directory refuse new files so the temp file write fails
        with unwritable(sra_dir):
            result = save_confirmed(
                updates={"interview_answers": {"iac_methodology": ["CDK"]}},
                working_directory=str(tmp_path),
            )
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot write" in result["message"]
        # No temp file left behind. Globbed: the temp name is context.json.tmp, so a check for
        # one literal name ("context.tmp", as this used to) passes whatever the cleanup does.
        assert list(sra_dir.glob("*.tmp")) == []


class TestSaveSraContextConcurrency:
    """save_sra_context serializes its read-merge-write under the .sra state lock.

    Tool calls are dispatched concurrently (see sra-agent-mcp), so two saves running at once
    would otherwise both read the same context.json and the later write drop the earlier's merge.
    """

    def test_holds_the_state_lock_while_reading(self, tmp_path):
        """The read that opens the read-modify-write runs with the state lock held.

        Deterministic proof the lock wraps the whole read-merge-write, not just the write:
        observed at read_context_json, and the lock is released once the call returns so it never
        leaks to the next request.
        """
        real_read = _context_io.read_context_json
        observed = {}

        def observing_read(sra_dir):
            observed["locked"] = _context_io._state_write_lock.locked()
            return real_read(sra_dir)

        with patch(
            "sra_agent_core.tools.save_sra_context.read_context_json",
            side_effect=observing_read,
        ):
            save_confirmed(
                updates={"organization": {"log_archive_account_id": "222222222222"}},
                working_directory=str(tmp_path),
            )

        assert observed["locked"] is True
        assert _context_io._state_write_lock.locked() is False

    def test_a_save_waiting_for_the_lock_stamps_after_the_writer_ahead_of_it(
        self, tmp_path, monkeypatch
    ):
        """A save that waited never writes an updated_at older than the one it replaces."""
        import time

        monkeypatch.setattr(save_module, "require_confirmation", lambda *a, **k: None)
        real_lock = save_module.sra_state_lock
        arrived = threading.Event()

        def _arriving_lock():
            arrived.set()
            return real_lock()

        monkeypatch.setattr(save_module, "sra_state_lock", _arriving_lock)
        result = {}

        def _save():
            result["value"] = save_sra_context(
                updates={"organization": {"log_archive_account_id": "222222222222"}},
                working_directory=str(tmp_path),
                customer_confirmed=True,
            )

        saver = threading.Thread(target=contextvars.copy_context().run, args=(_save,))
        path = tmp_path / ".sra" / "context.json"
        with _context_io.sra_state_lock():
            saver.start()
            assert arrived.wait(5)
            # Another writer saves context.json while the save waits for the lock.
            time.sleep(0.002)
            later_time = datetime.now(save_module.timezone.utc)
            later = later_time.isoformat()
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(save_module.new_context(later_time)))
        saver.join(5)

        assert result["value"]["status"] == "success", result["value"]
        document = json.loads(path.read_text())
        assert document["created_at"] == later
        assert document["updated_at"] > later

    def test_concurrent_saves_do_not_lose_updates(self, tmp_path, monkeypatch):
        """Two saves of different fields both survive.

        Without serializing the read-merge-write, both threads would read the same context.json
        (or its absence) and the later write drop the earlier's field. With the lock the deep-merge
        of the second sees the first's write, so both land. The barrier releases them together so
        they genuinely contend.

        The gate is stubbed out: a new save_sra_context dry run withdraws the earlier one, so two
        interleaved dry-run-then-confirm sequences can refuse one write, and this tests the lock.
        """
        monkeypatch.setattr(save_module, "require_confirmation", lambda *a, **k: None)
        barrier = threading.Barrier(2)

        def save(updates):
            barrier.wait(timeout=5)
            save_sra_context(
                updates=updates, working_directory=str(tmp_path), customer_confirmed=True
            )

        # Each thread in a copy of this context, as an MCP request runs, so it has the approver.
        threads = [
            threading.Thread(
                target=contextvars.copy_context().run,
                args=(save, {"organization": {"security_tooling_account_id": "111111111111"}}),
            ),
            threading.Thread(
                target=contextvars.copy_context().run,
                args=(save, {"organization": {"log_archive_account_id": "222222222222"}}),
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)

        organization = json.loads((tmp_path / ".sra" / "context.json").read_text())["organization"]
        assert organization["security_tooling_account_id"] == "111111111111"
        assert organization["log_archive_account_id"] == "222222222222"


class TestRecordingWhereTheAuditAccountCameFrom:
    """Whether the security tooling account was named by the customer or derived by this package.

    The whole reason this is persisted: the file outlives the conversation, and four checks,
    SRA-GUARDDUTY-14, SRA-SECURITYHUB-07, SRA-CONFIG-08, SRA-CLOUDTRAIL-13, compare the delegated
    administrator against the designated audit account. An id *derived from* that registration makes
    all four compare a thing to itself and report a PASS that establishes nothing, so the assessment
    has to be able to tell the two apart, and nothing in the value itself says which it is.

    The default is the point. An agent that puts the proposal to the customer and records their
    answer says so; an agent that skips that step and saves the suggestion says nothing, and the
    value is then recorded as what it is.
    """

    def _proposed(self, account_id, project):
        """Have this process propose an account for one project, the way the interview does.

        Args:
            account_id: The account to propose.
            project: The project directory it is proposed for.
        """
        with patch(
            f"{_PROPOSALS_MODULE}.propose_audit_account",
            lambda region: AccountProposal(account_id=account_id, source="administers GuardDuty"),
        ):
            proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(project))

    def _organization(self, tmp_path):
        """Read back the organization section of the written file.

        Args:
            tmp_path: The project directory.

        Returns:
            The section as a dict.
        """
        return json.loads((tmp_path / ".sra" / "context.json").read_text())["organization"]

    def test_a_proposal_saved_without_the_customer_is_recorded_as_proposed(self, tmp_path):
        # The hole this closes. Nothing about this call is a lie, the agent just never asked, so
        # nothing rejects it; what changes is that the file now says the value was not attested to,
        # and the four comparison checks skip instead of passing.
        self._proposed("222222222222", tmp_path)

        result = save_confirmed(
            updates={"organization": {"security_tooling_account_id": "222222222222"}},
            working_directory=str(tmp_path),
        )

        assert result["status"] == "success"
        assert self._organization(tmp_path) == {
            "security_tooling_account_id": "222222222222",
            "security_tooling_account_source": "proposed",
        }

    def test_a_confirmed_proposal_is_recorded_as_the_customers(self, tmp_path):
        # The flow the interview guidance asks for, and the only one that grades those four checks.
        self._proposed("222222222222", tmp_path)

        save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "security_tooling_account_source": "customer",
                }
            },
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path)["security_tooling_account_source"] == "customer"

    def test_an_account_nobody_proposed_is_left_alone(self, tmp_path):
        # The ordinary case: the customer answered the question. No provenance is recorded, and the
        # assessment reads that absence as theirs which is also what makes every project written
        # before this existed keep working.
        self._proposed("222222222222", tmp_path)

        save_confirmed(
            updates={"organization": {"security_tooling_account_id": "333333333333"}},
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path) == {"security_tooling_account_id": "333333333333"}

    def _proposed_from_config(self, account_id, project):
        """Have the real derivation propose an account read from Config's registration alone.

        Unlike ``_proposed``, nothing about the proposal is stubbed: GuardDuty and Security Hub
        report no administrator and Config's registration names the account: an organization where
        only Config has a delegated administrator. So this pins that a value derived from one of
        the newer sources is remembered as derived exactly as one from GuardDuty is.

        Args:
            account_id: The account Config's registration names.
            project: The project directory it is proposed for.

        Returns:
            The proposal the derivation made.
        """
        nothing = admin_tool_response()
        with patch.multiple(
            _PROPOSALS_MODULE,
            check_guardduty_delegated_admin=lambda region="": nothing,
            get_securityhub_administrator_account=lambda region="": nothing,
            list_delegated_administrators=lambda service_principal="", region="": {
                "status": "success",
                "data": {
                    "delegated_administrators": (
                        [{"account_id": account_id}]
                        if service_principal == "config.amazonaws.com"
                        else []
                    )
                },
            },
        ):
            return proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(project))

    def test_a_proposal_derived_from_config_and_saved_unconfirmed_is_recorded_as_proposed(
        self, tmp_path
    ):
        # What keeps SRA-CONFIG-08 from comparing Config's administrator against an account read
        # from Config's own registration and passing by construction.
        proposal = self._proposed_from_config("222222222222", tmp_path)
        assert proposal.account_id == "222222222222"
        assert "Config" in proposal.source

        save_confirmed(
            updates={"organization": {"security_tooling_account_id": "222222222222"}},
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path)["security_tooling_account_source"] == "proposed"

    def test_a_proposal_derived_from_config_and_confirmed_is_recorded_as_the_customers(
        self, tmp_path
    ):
        self._proposed_from_config("222222222222", tmp_path)

        save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "security_tooling_account_source": "customer",
                }
            },
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path)["security_tooling_account_source"] == "customer"

    def test_a_caller_may_record_a_proposal_as_one(self, tmp_path):
        # A value being parked rather than confirmed. Believed as sent: a caller telling the truth
        # about a suggestion is exactly what the schema is for.
        save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "security_tooling_account_source": "proposed",
                }
            },
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path)["security_tooling_account_source"] == "proposed"

    @pytest.mark.parametrize("value", ["", "guessed", "CUSTOMER", None, True, ["customer"]])
    def test_a_source_outside_the_vocabulary_is_refused(self, tmp_path, value):
        # Rejected rather than coerced, because the assessment branches on this: a spelling nothing
        # recognises would be read as neither, and the reader's fallback is "the customer's", which
        # is the direction that turns four checks into a PASS establishing nothing.
        result = save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "security_tooling_account_source": value,
                }
            },
            working_directory=str(tmp_path),
        )

        assert result["status"] == "error"
        assert "security_tooling_account_source" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    def test_the_source_is_a_recordable_key_and_not_an_interview_question(self):
        # It describes an answer rather than being one, so the writer accepts it and the interview
        # never asks for it, a declared field would become a question the customer is asked.
        assert "security_tooling_account_source" in _ALLOWED_ORGANIZATION_KEYS
        assert "security_tooling_account_source" not in {
            field.name for field in REQUIRED_INTERVIEW_FIELDS.values()
        }


class TestAProposalDoesNotOutliveItsConfirmation:
    """Two ways a recorded answer could have been demoted back to a suggestion.

    Both cost the customer the four checks they had just answered for -- SRA-GUARDDUTY-14,
    SRA-SECURITYHUB-07, SRA-CONFIG-08, SRA-CLOUDTRAIL-13 skip on a designation nobody confirmed --
    and both come from the same root: a remembered proposal is process-global and outlives the write
    that confirmed it. The fix is that the persisted attestation wins, and that the memory is scoped
    to the project it was derived for.
    """

    def _propose_for(self, account_id, project):
        """Have this process propose an account for one project.

        Args:
            account_id: The account to propose.
            project: The project directory it is proposed for.
        """
        with patch(
            f"{_PROPOSALS_MODULE}.propose_audit_account",
            lambda region: AccountProposal(account_id=account_id, source="administers GuardDuty"),
        ):
            proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(project))

    def _organization(self, project):
        """Read back the organization section of a project's context.json.

        Args:
            project: The project directory.

        Returns:
            The section as a dict.
        """
        return json.loads((project / ".sra" / "context.json").read_text())["organization"]

    def test_a_later_write_that_repeats_the_account_does_not_demote_it(self, tmp_path):
        # The realistic shape of this: the customer confirms the audit account, and the agent then
        # re-sends the organization section to add the log archive account, carrying the audit id
        # again without repeating its provenance. Stamping that write would merge "proposed" over
        # the recorded "customer" and skip four checks the customer had answered for.
        self._propose_for("222222222222", tmp_path)
        save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "security_tooling_account_source": "customer",
                }
            },
            working_directory=str(tmp_path),
        )

        save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_id": "222222222222",
                    "log_archive_account_id": "333333333333",
                }
            },
            working_directory=str(tmp_path),
        )

        organization = self._organization(tmp_path)
        assert organization["security_tooling_account_source"] == "customer"
        assert organization["log_archive_account_id"] == "333333333333"

    def test_one_projects_proposal_is_not_another_projects_answer(self, tmp_path):
        # One process can serve several projects -- that is the MCP server -- and an account id is
        # not unique to a project. Without the project in the key, project A's derived value would
        # be recorded as derived for project B, whose customer named it themselves.
        project_a = tmp_path / "a"
        project_b = tmp_path / "b"
        project_a.mkdir()
        project_b.mkdir()
        self._propose_for("222222222222", project_a)

        save_confirmed(
            updates={"organization": {"security_tooling_account_id": "222222222222"}},
            working_directory=str(project_b),
        )

        # B's write carried no provenance and B was never proposed to, so nothing is stamped and the
        # value reads as the customer's, which is what it is.
        assert self._organization(project_b) == {"security_tooling_account_id": "222222222222"}

    def test_the_same_write_in_the_project_that_was_proposed_to_is_still_stamped(self, tmp_path):
        # The other side of the same key, so the test above cannot pass by the scoping being broken
        # in the other direction.
        self._propose_for("222222222222", tmp_path)

        save_confirmed(
            updates={"organization": {"security_tooling_account_id": "222222222222"}},
            working_directory=str(tmp_path),
        )

        assert self._organization(tmp_path)["security_tooling_account_source"] == "proposed"

    def test_an_existing_section_that_attests_to_nothing_does_not_protect_the_write(self, tmp_path):
        # The narrow case between the two above: the project already has organization data, so there
        # is a section to consult, but it carries no attestation for this account. The write is a
        # suggestion being saved and is recorded as one.
        save_confirmed(
            updates={"organization": {"log_archive_account_id": "333333333333"}},
            working_directory=str(tmp_path),
        )
        self._propose_for("222222222222", tmp_path)

        save_confirmed(
            updates={"organization": {"security_tooling_account_id": "222222222222"}},
            working_directory=str(tmp_path),
        )

        organization = self._organization(tmp_path)
        assert organization["security_tooling_account_source"] == "proposed"
        assert organization["log_archive_account_id"] == "333333333333"


# Each designated account's id key and the key recording that the organization has none. Built from
# the descriptor; TestAllowedKeys pins the literal key names.
ABSENCE_PAIRS = [
    pytest.param(account.id_key, account.absent_key, id=account.role.split()[0])
    for account in DESIGNATED_ACCOUNTS
]


def test_every_designated_account_has_a_contradiction_sentence():
    # _contradicted_absence indexes this by every designated account, so one added without a
    # sentence would raise KeyError on the first save recording its absence after a proposal.
    assert set(_CONTRADICTIONS) == {account.id_key for account in DESIGNATED_ACCOUNTS}
    assert all("{accounts}" in sentence for sentence in _CONTRADICTIONS.values())


class TestRecordingThatAnAccountDoesNotExist:
    """ "We don't have one", "I'd rather not say" and "skip" are three different writes."""

    def organization(self, tmp_path):
        return json.loads((tmp_path / ".sra" / "context.json").read_text())["organization"]

    def save(self, tmp_path, organization, **kwargs):
        return save_confirmed(
            updates={"organization": organization}, working_directory=str(tmp_path), **kwargs
        )

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_absent_is_a_null_id_beside_a_true_absent_key(self, tmp_path, id_key, absent_key):
        result = self.save(tmp_path, {id_key: None, absent_key: True})
        assert result["status"] == "success"
        assert self.organization(tmp_path) == {id_key: None, absent_key: True}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_an_absent_key_sent_alone_stores_the_id_as_null(self, tmp_path, id_key, absent_key):
        assert self.save(tmp_path, {absent_key: True})["status"] == "success"
        assert self.organization(tmp_path) == {absent_key: True, id_key: None}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_declined_is_a_null_id_with_no_absent_key(self, tmp_path, id_key, absent_key):
        assert self.save(tmp_path, {id_key: None})["status"] == "success"
        assert self.organization(tmp_path) == {id_key: None}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_an_absent_key_beside_a_real_id_is_refused(self, tmp_path, id_key, absent_key):
        result = self.save(tmp_path, {id_key: "111111111111", absent_key: True})
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "not both" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    @pytest.mark.parametrize("value", [None, "true", "false", 1, 0])
    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_an_absent_key_is_only_ever_a_boolean(self, tmp_path, id_key, absent_key, value):
        result = self.save(tmp_path, {id_key: None, absent_key: value})
        assert result["error_type"] == "validation"
        # A string can carry text from outside, so it is quoted. A number or null cannot.
        shown = f"\x02{json.dumps(value)}\x03" if isinstance(value, str) else json.dumps(value)
        assert result["message"].startswith(
            f"organization.{absent_key} must be true or false, got {shown}."
        )
        assert result["message"].endswith(
            "account. Send false to withdraw a recorded absence, and leave the key out otherwise."
        )

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_false_withdraws_an_absence_into_a_declination(self, tmp_path, id_key, absent_key):
        # "We don't have one", then "actually, I'd rather not say".
        self.save(tmp_path, {id_key: None, absent_key: True})
        assert self.save(tmp_path, {id_key: None, absent_key: False})["status"] == "success"
        assert self.organization(tmp_path) == {id_key: None}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_false_sent_alone_withdraws_it_too(self, tmp_path, id_key, absent_key):
        self.save(tmp_path, {id_key: None, absent_key: True})
        self.save(tmp_path, {absent_key: False})
        assert self.organization(tmp_path) == {id_key: None}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_false_beside_a_real_id_records_the_id(self, tmp_path, id_key, absent_key):
        self.save(tmp_path, {id_key: None, absent_key: True})
        self.save(tmp_path, {id_key: "111111111111", absent_key: False})
        assert self.organization(tmp_path) == {id_key: "111111111111"}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_false_is_never_stored(self, tmp_path, id_key, absent_key):
        assert self.save(tmp_path, {id_key: None, absent_key: False})["status"] == "success"
        assert self.organization(tmp_path) == {id_key: None}

    def test_an_absent_key_beside_a_source_is_refused(self, tmp_path):
        result = self.save(
            tmp_path,
            {
                "security_tooling_account_absent": True,
                "security_tooling_account_source": "customer",
            },
        )
        assert result["error_type"] == "validation"
        assert "security_tooling_account_source" in result["message"]
        assert not (tmp_path / ".sra" / "context.json").exists()

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_naming_the_account_later_removes_the_absent_key(self, tmp_path, id_key, absent_key):
        self.save(tmp_path, {id_key: None, absent_key: True})
        self.save(tmp_path, {id_key: "111111111111"})
        assert self.organization(tmp_path) == {id_key: "111111111111"}

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_an_echoed_null_id_keeps_the_absent_key(self, tmp_path, id_key, absent_key):
        # An agent re-sending the section to add another answer carries the null id again.
        self.save(tmp_path, {id_key: None, absent_key: True})
        self.save(tmp_path, {id_key: None})
        assert self.organization(tmp_path) == {id_key: None, absent_key: True}

    def test_recording_no_audit_account_drops_the_old_ids_provenance(self, tmp_path):
        self.save(
            tmp_path,
            {
                "security_tooling_account_id": "111111111111",
                "security_tooling_account_source": "customer",
            },
        )
        self.save(tmp_path, {"security_tooling_account_absent": True})
        assert self.organization(tmp_path) == {
            "security_tooling_account_id": None,
            "security_tooling_account_absent": True,
        }

    @pytest.mark.parametrize("id_key,absent_key", ABSENCE_PAIRS)
    def test_another_answer_leaves_the_absent_key_alone(self, tmp_path, id_key, absent_key):
        self.save(tmp_path, {id_key: None, absent_key: True})
        other = (
            "log_archive_account_id"
            if id_key == "security_tooling_account_id"
            else "security_tooling_account_id"
        )
        self.save(tmp_path, {other: "111111111111"})
        assert self.organization(tmp_path)[absent_key] is True

    def test_the_dry_run_names_both_keys(self, tmp_path):
        result = save_sra_context(
            updates={"organization": {"log_archive_account_absent": True}},
            working_directory=str(tmp_path),
        )
        assert result["error_type"] == "confirmation_required"
        assert "organization.log_archive_account_absent = \x02true\x03" in result["message"]
        assert "organization.log_archive_account_id = \x02null\x03" in result["message"]


class TestAbsenceAgainstAProposal:
    """Saying there is no security tooling account when a registration names one."""

    def propose(self, account_id, project):
        with patch(
            f"{_PROPOSALS_MODULE}.propose_audit_account",
            lambda region: AccountProposal(account_id=account_id, source="administers GuardDuty"),
        ):
            proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(project))

    def dry_run(self, tmp_path, organization):
        return save_sra_context(
            updates={"organization": organization}, working_directory=str(tmp_path)
        )

    @staticmethod
    def contradiction(accounts):
        return (
            f"This contradicts the organization's delegated-administrator registrations, which "
            f"name {accounts} as administering its security services. Put that to the customer: "
            f"if one is their security tooling account, save its id, which replaces the recorded "
            f"absence."
        )

    def test_the_dry_run_puts_the_contradiction_to_the_customer(self, tmp_path):
        self.propose("222222222222", tmp_path)
        result = self.dry_run(tmp_path, {"security_tooling_account_absent": True})
        assert result["error_type"] == "confirmation_required"
        assert self.contradiction("222222222222") in result["message"]

    def test_both_sides_of_a_conflict_are_a_contradiction(self, tmp_path):
        conflict = AccountProposal(
            conflict="GuardDuty and Security Hub disagree",
            conflicting_accounts=("333333333333", "222222222222"),
        )
        with patch(f"{_PROPOSALS_MODULE}.propose_audit_account", lambda region: conflict):
            proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(tmp_path))
        result = self.dry_run(tmp_path, {"security_tooling_account_absent": True})
        assert self.contradiction("222222222222, 333333333333") in result["message"]

    def test_a_conflict_is_not_recorded_as_a_proposal(self, tmp_path):
        # Naming one side of a conflict is a choice, not a derived value handed back.
        conflict = AccountProposal(conflict="disagree", conflicting_accounts=("222222222222",))
        with patch(f"{_PROPOSALS_MODULE}.propose_audit_account", lambda region: conflict):
            proposal_for(AUDIT_ACCOUNT_PATH, "us-east-1", str(tmp_path))
        assert not was_proposed(AUDIT_ACCOUNT_PATH, "222222222222", str(tmp_path))

    def test_no_proposal_means_no_contradiction(self, tmp_path):
        result = self.dry_run(tmp_path, {"security_tooling_account_absent": True})
        assert "contradicts" not in result["message"]

    def test_a_proposal_for_another_project_is_not_a_contradiction(self, tmp_path):
        self.propose("222222222222", tmp_path / "elsewhere")
        result = self.dry_run(tmp_path, {"security_tooling_account_absent": True})
        assert "contradicts" not in result["message"]

    def test_an_audit_proposal_does_not_contradict_an_absent_log_archive(self, tmp_path):
        self.propose("222222222222", tmp_path)
        result = self.dry_run(tmp_path, {"log_archive_account_absent": True})
        assert "contradicts" not in result["message"]

    def propose_log_archive(self, project, **proposal):
        """Record a log archive proposal for a project, as a load deriving one would.

        Args:
            project: The project directory.
            **proposal: The AccountProposal's fields.
        """
        with patch(
            f"{_PROPOSALS_MODULE}.propose_log_archive_account",
            lambda region: AccountProposal(**proposal),
        ):
            proposal_for(LOG_ARCHIVE_ACCOUNT_PATH, "us-east-1", str(project))

    @staticmethod
    def log_archive_contradiction(accounts):
        """The sentence saying an absent log archive account contradicts what was suggested.

        Args:
            accounts: The suggested accounts, as the sentence lists them.

        Returns:
            The sentence.
        """
        return (
            f"This contradicts the organization's own records, which suggested {accounts} as its "
            f"log archive account, from its Control Tower landing zone or an account's name. Put "
            f"that to the customer: if one is their log archive account, save its id, which "
            f"replaces the recorded absence."
        )

    def test_an_absent_log_archive_contradicts_a_proposed_one(self, tmp_path):
        self.propose_log_archive(tmp_path, account_id="333333333333", source="its name")
        result = self.dry_run(tmp_path, {"log_archive_account_absent": True})
        assert result["error_type"] == "confirmation_required"
        assert self.log_archive_contradiction("333333333333") in result["message"]

    def test_an_absent_log_archive_contradicts_every_named_candidate(self, tmp_path):
        self.propose_log_archive(
            tmp_path, conflict="two", conflicting_accounts=("444444444444", "333333333333")
        )
        result = self.dry_run(tmp_path, {"log_archive_account_absent": True})
        assert self.log_archive_contradiction("333333333333, 444444444444") in result["message"]

    def test_a_log_archive_proposal_does_not_contradict_an_absent_audit_account(self, tmp_path):
        self.propose_log_archive(tmp_path, account_id="333333333333", source="its name")
        result = self.dry_run(tmp_path, {"security_tooling_account_absent": True})
        assert "contradicts" not in result["message"]

    def test_both_absent_against_both_proposals_says_both(self, tmp_path):
        self.propose("222222222222", tmp_path)
        self.propose_log_archive(tmp_path, account_id="333333333333", source="its name")
        result = save_confirmed(
            updates={
                "organization": {
                    "security_tooling_account_absent": True,
                    "log_archive_account_absent": True,
                }
            },
            working_directory=str(tmp_path),
        )
        assert result["data"]["warnings"] == [
            f"{self.contradiction('222222222222')} "
            f"{self.log_archive_contradiction('333333333333')}"
        ]

    def test_the_customer_can_still_confirm_that_they_have_none(self, tmp_path):
        self.propose("222222222222", tmp_path)
        result = save_confirmed(
            updates={"organization": {"security_tooling_account_absent": True}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        # And the write's warnings repeat the dry run's sentence word for word.
        assert result["data"]["warnings"] == [self.contradiction("222222222222")]

    def test_a_write_with_nothing_contradicted_carries_no_warning(self, tmp_path):
        result = save_confirmed(
            updates={"organization": {"security_tooling_account_absent": True}},
            working_directory=str(tmp_path),
        )
        assert "warnings" not in result["data"]


class TestTheDryRunNamesTheProject:
    """The customer approves a write into a directory they can see, not "the project"."""

    def test_the_resolved_directory_is_named(self, tmp_path):
        message = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(tmp_path),
        )["message"]
        assert str(tmp_path.resolve()) in message


class TestALinkedSraLayoutIsRefusedByTheDryRun:
    """The dry run refuses what the confirmed call would refuse, so it never promises that write."""

    @pytest.mark.parametrize("linked", [".sra", "context.json"], ids=["directory", "file"])
    def test_the_dry_run_refuses_it_and_writes_nothing(self, tmp_path, linked):
        project, elsewhere = tmp_path / "project", tmp_path / "elsewhere"
        project.mkdir()
        elsewhere.mkdir()
        if linked == ".sra":
            (project / ".sra").symlink_to(elsewhere, target_is_directory=True)
        else:
            (project / ".sra").mkdir()
            (project / ".sra" / "context.json").symlink_to(elsewhere / "victim")

        result = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(project),
        )

        assert result["error_type"] == "validation", result
        # The write's refusal, not the read's: the dry run checks what the confirmed call writes.
        assert "refusing to write through" in result["message"]
        assert "symbolic link" in result["message"]
        assert list(elsewhere.iterdir()) == []


class TestAnSraLayoutAnotherUserControlsIsRefusedByTheDryRun:
    """The dry run makes the write's owner and link-count checks, not only the read's, so its
    refusal is the one the confirmed call would return."""

    @staticmethod
    def _dry_run(project):
        return save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(project),
        )

    @posix_only("the owner checks run on POSIX only")
    def test_a_directory_another_user_owns(self, tmp_path):
        sra = tmp_path / ".sra"
        sra.mkdir()
        (sra / "context.json").write_text("{}")
        with patch("os.fstat", side_effect=owned_by_another_user(sra)):
            result = self._dry_run(tmp_path)
        assert result["error_type"] == "validation", result
        assert (
            f"refusing to write to \x02{sra}\x03: it is a directory owned by uid"
            in result["message"]
        )

    @posix_only("the link-count check runs on POSIX only")
    def test_a_context_file_with_a_second_hard_link(self, tmp_path):
        sra = tmp_path / ".sra"
        sra.mkdir()
        (tmp_path / "elsewhere.json").write_text("{}")
        os.link(tmp_path / "elsewhere.json", sra / "context.json")
        result = self._dry_run(tmp_path)
        assert result["error_type"] == "validation", result
        assert f"refusing to write to \x02{sra / 'context.json'}\x03: it has 2 hard links" in (
            result["message"]
        )
        assert (tmp_path / "elsewhere.json").read_text() == "{}"


class TestTwoAnswersApprovedTogether:
    """An assessment can ask for both designated accounts at once; each save replaces the last."""

    _LOG_ARCHIVE = {"organization": {"log_archive_account_id": "222222222222"}}
    _AUDIT = {"organization": {"security_tooling_account_id": "111111111111"}}

    def test_the_earlier_of_two_dry_runs_is_told_to_merge_them(self, tmp_path):
        directory = str(tmp_path)
        for updates in (self._LOG_ARCHIVE, self._AUDIT):
            assert save_sra_context(updates=updates, working_directory=directory)["error_type"] == (
                "confirmation_required"
            )
        refused = save_sra_context(
            updates=self._LOG_ARCHIVE, working_directory=directory, customer_confirmed=True
        )
        assert "A newer dry run of this tool replaced" in refused["message"]
        assert "with everything they approved in that one call" in refused["message"]

    def test_both_accounts_in_one_call_write_both(self, tmp_path):
        both = {
            "organization": {**self._LOG_ARCHIVE["organization"], **self._AUDIT["organization"]}
        }
        result = save_confirmed(updates=both, working_directory=str(tmp_path))
        assert result["status"] == "success"
        organization = json.loads((tmp_path / ".sra" / "context.json").read_text())["organization"]
        assert organization["log_archive_account_id"] == "222222222222"
        assert organization["security_tooling_account_id"] == "111111111111"
