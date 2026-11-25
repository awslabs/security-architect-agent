# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.response - ToolResponse builders and formatters."""

import json
import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from conftest import LEAKED_ARN, published_provenance, safe_call_error, sanitized

import sra_agent_core.helpers.parameters as parameters_module
from sra_agent_core.helpers import (
    KNOWLEDGE_BASE_ID_ENV,
    ErrorType,
    ToolResponseBuilder,
    clamp,
    clear_provenance_cache,
    configured_resource,
    delegated_admin_response,
    error_summary,
    fmt_ts,
    is_safe_call_error,
    kb_provenance,
    require_non_empty,
    resolve_kb_min_score,
    resolve_kb_stale_after_days,
    sanitized_call_error,
    sanitized_call_message,
    sanitized_error,
    sanitized_message,
    success_response,
    validation_error,
)
from sra_agent_core.helpers.response import admin_enabled, resolve_kb_guardrail
from sra_agent_core.helpers.untrusted import unquote


class TestSuccessResponse:
    """Tests for success_response helper."""

    def test_wraps_data(self):
        """Test that success_response wraps data in standard format."""
        result = success_response({"key": "value"})
        assert result == {"status": "success", "data": {"key": "value"}}

    def test_wraps_list(self):
        """Test that success_response works with list data."""
        result = success_response([1, 2, 3])
        assert result == {"status": "success", "data": [1, 2, 3]}


class TestValidationError:
    """Tests for validation_error helper."""

    def test_returns_error_format(self):
        """Test that validation_error returns correct structure."""
        result = validation_error("bad input")
        assert result == {"status": "error", "error_type": "validation", "message": "bad input"}

    def test_error_type_is_enum(self):
        """Test that validation_error uses ErrorType enum."""
        result = validation_error("bad")
        assert result["error_type"] == ErrorType.VALIDATION
        assert result["error_type"] == "validation"


class TestSanitizedError:
    """Tests for sanitized_error helper."""

    def test_success_result_is_returned_unchanged(self):
        """A success result passes through untouched."""
        result = {"status": "success", "data": {"k": "v"}}
        assert sanitized_error(result) == result

    def test_preserves_operation_and_code_and_drops_raw_tail(self):
        # The caller-safe half (operation + AWS code) survives so the agent knows which call and
        # error it hit; the raw ARN-bearing message tail does not.
        arn = "arn:aws:sts::123456789012:assumed-role/Secret/leak"
        raw = {
            "status": "error",
            "error_type": ErrorType.ACCESS_DENIED,
            "message": f"bedrock-agent-runtime.retrieve [us-east-1]: [AccessDeniedException] {arn}",
            "operation": "bedrock-agent-runtime.retrieve",
            "code": "AccessDeniedException",
        }
        out = sanitized_error(raw)
        assert out["error_type"] == ErrorType.ACCESS_DENIED
        assert unquote(out["message"]) == (
            f"bedrock-agent-runtime.retrieve: AccessDeniedException: "
            f"{error_summary(ErrorType.ACCESS_DENIED.value)}"
        )
        assert arn not in out["message"]

    def test_falls_back_to_bare_summary_without_structured_context(self):
        # An error built outside safe_call (no operation/code at all) degrades to the bare
        # classification summary rather than exposing an unstructured message.
        raw = {
            "status": "error",
            "error_type": ErrorType.UNEXPECTED,
            "message": "s3.upload_fileobj: ValueError: embedded null byte",
        }
        out = sanitized_error(raw)
        assert out["message"] == error_summary(ErrorType.UNEXPECTED.value)

    def test_keeps_every_other_key_and_drops_the_safe_call_ones(self):
        raw = {
            **safe_call_error("guardduty.list_detectors"),
            "safe_message": "guardduty.list_detectors: AccessDeniedException; remedy",
            "next_actions": ["Retry once the role is fixed."],
        }

        out = sanitized_error(raw)

        assert out == {
            "status": "error",
            "error_type": "access_denied",
            "message": "guardduty.list_detectors: AccessDeniedException; remedy",
            "next_actions": ["Retry once the role is fixed."],
        }
        assert "operation" in raw


class TestSanitizedMessage:
    """Tests for sanitized_message, the message half of sanitized_error."""

    def test_is_the_message_sanitized_error_would_build(self):
        # A caller that can only report a string (a per-file rejected[] row, an ingestion outcome)
        # gets operation and code, not the bare summary it used to fall back to. Pinned literally
        # rather than only against sanitized_error: that one delegates here, so comparing the two
        # holds by construction and cannot fail. The equality is kept alongside to say which
        # direction the delegation runs, but the literal is what has teeth.
        raw = {
            "status": "error",
            "error_type": ErrorType.ACCESS_DENIED,
            "message": "s3.upload_fileobj [us-east-1]: [AccessDenied] arn:aws:iam::1:role/Secret",
            "operation": "s3.upload_fileobj",
            "code": "AccessDenied",
        }
        assert unquote(sanitized_message(raw)) == (
            f"s3.upload_fileobj: AccessDenied: {error_summary(ErrorType.ACCESS_DENIED.value)}"
        )
        assert sanitized_message(raw) == sanitized_error(raw)["message"]

    def test_distinguishes_two_failures_that_share_a_classification(self):
        # The point of the fix: both classify as unexpected, so a bare error_summary rendered them
        # as the same "an unexpected error occurred" string and a batch of rows was undiagnosable.
        def err(code):
            return {
                "status": "error",
                "error_type": ErrorType.UNEXPECTED,
                "message": f"s3.upload_fileobj [us-east-1]: [{code}] arn:aws:kms::1:key/abc",
                "operation": "s3.upload_fileobj",
                "code": code,
            }

        kms = sanitized_message(err("KMS.KMSInvalidStateException"))
        internal = sanitized_message(err("InternalError"))
        assert kms != internal
        assert "KMS.KMSInvalidStateException" in kms
        assert "arn:aws:kms" not in kms

    def test_a_success_result_yields_no_message_rather_than_a_failure_summary(self):
        # A success carries no error_type, so error_summary would default to "the operation failed"
        # and the caller would embed that in a rejected[] row or ingestion outcome for a file that
        # uploaded fine. Empty is the only honest answer. (sanitized_error's own pass-through on a
        # success is pinned in TestSanitizedError, so it is not restated here.)
        ok = {"status": "success", "data": {"key": "content/custom/policy.md"}}
        assert sanitized_message(ok) == ""


class TestSanitizedCallError:
    """Tests for sanitized_call_error, which sanitizes only the errors safe_call produced."""

    def test_a_client_error_keeps_operation_and_code_and_drops_the_arn(self):
        out = sanitized_call_error(safe_call_error("guardduty.list_detectors"))

        assert out == {
            "status": "error",
            "error_type": "access_denied",
            "message": sanitized("guardduty.list_detectors"),
        }

    def test_an_error_with_operation_and_no_code_names_the_operation(self):
        raw = {
            "status": "error",
            "error_type": ErrorType.UNEXPECTED,
            "message": f"guardduty.list_detectors: ValueError: {LEAKED_ARN}",
            "operation": "guardduty.list_detectors",
        }

        out = sanitized_call_error(raw)

        assert out["message"] == (
            f"guardduty.list_detectors: {error_summary(ErrorType.UNEXPECTED.value)}"
        )
        assert out["error_type"] == ErrorType.UNEXPECTED

    def test_a_safe_message_is_used_as_is(self):
        raw = {
            **safe_call_error("config.describe_configuration_recorders"),
            "safe_message": "config.describe_configuration_recorders: cannot assume X in 1",
        }

        assert sanitized_call_error(raw)["message"] == raw["safe_message"]

    @pytest.mark.parametrize("operation", [None, "", 0])
    def test_an_error_without_a_truthy_operation_is_returned_unchanged(self, operation):
        raw = validation_error("trail_name is required and must be a non-empty string.")
        if operation is not None:
            raw["operation"] = operation

        assert sanitized_call_error(raw) is raw

    def test_a_success_carrying_operation_is_returned_unchanged(self):
        result = {"status": "success", "data": {"operation": "x.y"}, "operation": "x.y"}

        assert sanitized_call_error(result) is result

    def test_a_result_without_status_is_returned_unchanged(self):
        result = {"operation": "guardduty.list_detectors", "message": LEAKED_ARN}

        assert sanitized_call_error(result) is result


class TestIsSafeCallError:
    """Tests for is_safe_call_error, the test both pass-through sanitizers use."""

    def test_a_safe_call_error_is_one(self):
        assert is_safe_call_error(safe_call_error("s3.list_buckets"))

    @pytest.mark.parametrize(
        "result",
        [
            validation_error("region is required"),
            {"status": "success", "operation": "s3.list_buckets"},
            {"status": "error", "operation": ""},
            {"operation": "s3.list_buckets"},
            None,
            "error",
        ],
    )
    def test_anything_else_is_not(self, result):
        assert not is_safe_call_error(result)


class TestSanitizedCallMessage:
    """Tests for sanitized_call_message, the message of sanitized_call_error as a string."""

    def test_a_safe_call_error_is_sanitized(self):
        assert sanitized_call_message(safe_call_error("s3.list_buckets")) == sanitized(
            "s3.list_buckets"
        )

    def test_an_error_built_outside_safe_call_keeps_its_message(self):
        raw = validation_error("region is required")

        assert sanitized_call_message(raw) == "region is required"

    def test_an_error_with_no_message_is_empty(self):
        assert sanitized_call_message({"status": "error", "error_type": "unexpected"}) == ""


class TestRequireNonEmpty:
    """Tests for require_non_empty helper."""

    def test_all_valid_returns_none(self):
        """Test that non-empty string params return None (no error)."""
        assert require_non_empty(region="us-east-1", detector_id="d-1") is None

    @pytest.mark.parametrize("value", ["", "   ", None])
    def test_blank_or_none_is_validation_error(self, value):
        """Test that empty, whitespace-only, and None values are rejected."""
        result = require_non_empty(region=value)
        assert result["error_type"] == "validation"
        assert result["message"] == "region is required and must be a non-empty string."

    @pytest.mark.parametrize("value", [0, 123, ["x"], b"bytes", True])
    def test_non_string_is_validation_error(self, value):
        """Test that a non-string value is rejected instead of crashing on .strip().

        True is included because bool subclasses int, so it is not a str and is rejected.
        """
        result = require_non_empty(region=value)
        assert result["error_type"] == "validation"

    def test_reports_first_blank_param(self):
        """Test that the first blank param (insertion order) is the one reported."""
        result = require_non_empty(region="", detector_id="d-1")
        assert result["message"] == "region is required and must be a non-empty string."


class TestClamp:
    """Tests for clamp helper."""

    def test_within_range(self):
        """Test that value within range is unchanged."""
        assert clamp(5, 1, 10) == 5

    def test_below_minimum(self):
        """Test that value below min is clamped up."""
        assert clamp(-5, 1, 100) == 1

    def test_above_maximum(self):
        """Test that value above max is clamped down."""
        assert clamp(500, 1, 50) == 50

    def test_at_boundary(self):
        """Test that boundary values are returned as-is."""
        assert clamp(1, 1, 100) == 1
        assert clamp(100, 1, 100) == 100


class TestFmtTs:
    """Tests for fmt_ts helper."""

    def test_datetime_serializes_to_iso8601(self):
        """Test that a datetime is formatted as ISO 8601 with the 'T' separator."""
        assert fmt_ts(datetime(2024, 6, 1, tzinfo=timezone.utc)) == "2024-06-01T00:00:00+00:00"

    def test_none_serializes_to_none(self):
        """Test that an absent (None) timestamp stays None, not ""."""
        assert fmt_ts(None) is None


class TestToolResponseBuilder:
    """Tests for ToolResponseBuilder."""

    def test_envelope_and_added_fields(self):
        """Test the common envelope plus tool-specific fields."""
        result = (
            ToolResponseBuilder(configured=True, region="us-east-1", message="ok")
            .add(count=2)
            .build()
        )
        assert result == {
            "status": "success",
            "data": {
                "configured": True,
                "region": "us-east-1",
                "message": "ok",
                "count": 2,
            },
        }

    def test_truncated_only_added_when_true(self):
        """Test that truncated is omitted when False and present when True."""
        without = ToolResponseBuilder(True, "us-east-1", "m").truncated(False).build()
        assert "truncated" not in without["data"]

        with_flag = ToolResponseBuilder(True, "us-east-1", "m").truncated(True).build()
        assert with_flag["data"]["truncated"] is True

    def test_errors_only_added_when_present(self):
        """Test that error_detail is omitted when empty and joined when present."""
        without = ToolResponseBuilder(True, "us-east-1", "m").errors([]).build()
        assert "error_detail" not in without["data"]

        with_errors = ToolResponseBuilder(True, "us-east-1", "m").errors(["a", "b"]).build()
        assert with_errors["data"]["error_detail"] == "a; b"


class TestDelegatedAdminResponse:
    """Tests for the shared delegated_admin_response builder (zero/one/many admins)."""

    def test_no_admins_is_gap(self):
        """No admin entries reports configured=false with a not-configured message."""
        result = delegated_admin_response(
            "us-east-1", "Security Hub", [], id_key="AccountId", status_key="Status"
        )
        data = result["data"]
        assert data["configured"] is False
        assert data["admin_account_id"] is None
        assert data["admin_count"] == 0
        assert "No Security Hub delegated administrator" in data["message"]

    def test_single_admin(self):
        """One admin reports configured with the single-admin message and account id."""
        entries = [{"AccountId": "111122223333", "Status": "ENABLED"}]
        result = delegated_admin_response(
            "us-east-1", "Security Hub", entries, id_key="AccountId", status_key="Status"
        )
        data = result["data"]
        assert data["configured"] is True
        assert data["admin_account_id"] == "111122223333"
        assert data["admin_count"] == 1
        assert data["message"] == "Security Hub delegated admin is 111122223333"

    def test_multiple_admins_listed(self):
        """More than one admin lists every id in the message, not just the first."""
        entries = [
            {"AccountId": "111122223333", "Status": "ENABLED"},
            {"AccountId": "444455556666", "Status": "ENABLED"},
        ]
        result = delegated_admin_response(
            "us-east-1", "CloudTrail", entries, id_key="AccountId", status_key="Status"
        )
        data = result["data"]
        assert data["admin_count"] == 2
        assert "2 delegated admins" in data["message"]
        assert "111122223333" in data["message"]
        assert "444455556666" in data["message"]

    def test_alternate_keys_and_truncation(self):
        """Honors service-specific keys (GuardDuty's AdminAccountId/AdminStatus) and truncated."""
        entries = [{"AdminAccountId": "777788889999", "AdminStatus": "ENABLED"}]
        result = delegated_admin_response(
            "us-east-1",
            "GuardDuty",
            entries,
            id_key="AdminAccountId",
            status_key="AdminStatus",
            truncated=True,
        )
        data = result["data"]
        assert data["admin_accounts"][0]["account_id"] == "777788889999"
        assert data["truncated"] is True


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("ENABLED", True),
        ("enabled", True),
        (" ENABLED ", True),
        ("DISABLE_IN_PROGRESS", False),
        ("", False),
        (None, False),
    ],
)
def test_only_an_enabled_status_is_administering(status, expected):
    assert admin_enabled(status) is expected


class TestResolveKbMinScore:
    """Where a retrieval's relevance floor comes from.

    Configurable because 0.4 describes one corpus embedded by one model rather than relevance
    itself, and because the failure mode is silent: a floor set too high filters every passage, and
    an empty retrieval is what the tool reports as the SRA having nothing to say.
    """

    def test_the_default_applies_when_nothing_is_configured(self, monkeypatch):
        monkeypatch.delenv("SRA_KB_MIN_SCORE", raising=False)
        assert resolve_kb_min_score() == 0.4

    def test_the_environment_moves_it(self, monkeypatch):
        monkeypatch.setenv("SRA_KB_MIN_SCORE", "0.15")
        assert resolve_kb_min_score() == 0.15

    def test_a_caller_that_names_one_wins(self, monkeypatch):
        # The caller is asking about one query; the environment describes the deployment.
        monkeypatch.setenv("SRA_KB_MIN_SCORE", "0.15")
        assert resolve_kb_min_score(0.7) == 0.7

    def test_zero_from_a_caller_is_a_floor_and_not_an_absence(self, monkeypatch):
        # Why the sentinel is None: 0.0 means "return everything the search matched", which a
        # falsy-sentinel resolver would silently read as "nothing was asked for".
        monkeypatch.setenv("SRA_KB_MIN_SCORE", "0.9")
        assert resolve_kb_min_score(0.0) == 0.0

    @pytest.mark.parametrize("configured,expected", [("5.0", 1.0), ("-2", 0.0)])
    def test_a_floor_outside_the_range_is_clamped_to_it(self, monkeypatch, configured, expected):
        # Only out-of-range values, so this tests clamping rather than re-testing the in-range read
        # that test_the_environment_moves_it already covers.
        monkeypatch.setenv("SRA_KB_MIN_SCORE", configured)
        assert resolve_kb_min_score() == expected

    @pytest.mark.parametrize("configured", ["not-a-number", "0.4.4", "0,4"])
    def test_a_floor_that_is_not_a_number_falls_back_to_the_default(self, monkeypatch, configured):
        # One typo in one environment variable must not be an agent that cannot ground anything.
        monkeypatch.setenv("SRA_KB_MIN_SCORE", configured)
        assert resolve_kb_min_score() == 0.4

    @pytest.mark.parametrize("configured", ["nan", "NaN", "-nan", "inf", "-inf"])
    def test_a_floor_that_is_not_a_usable_number_falls_back_too(self, monkeypatch, configured):
        # NaN is the one that matters, because clamping gets it silently wrong: every comparison
        # against NaN is false, so max(0.0, min(1.0, nan)) is 1.0, the most restrictive floor
        # there is. It parses, so the ValueError path never sees it, and the result is a knowledge
        # base that returns nothing while reporting that the SRA has nothing to say. The infinities
        # would clamp correctly and are refused anyway, so one rule covers every unusable value.
        monkeypatch.setenv("SRA_KB_MIN_SCORE", configured)
        assert resolve_kb_min_score() == 0.4

    def test_a_nan_from_a_caller_is_refused_the_same_way(self, monkeypatch):
        monkeypatch.delenv("SRA_KB_MIN_SCORE", raising=False)
        assert resolve_kb_min_score(float("nan")) == 0.4

    @pytest.mark.parametrize("configured", ["", "   "])
    def test_a_blank_setting_is_the_same_as_not_setting_it(self, monkeypatch, configured):
        # An exported-but-empty variable is the shape a shell script leaves behind.
        monkeypatch.setenv("SRA_KB_MIN_SCORE", configured)
        assert resolve_kb_min_score() == 0.4


class TestAHalfConfiguredGuardrail:
    """One of the two guardrail variables set applies no guardrail, and says so."""

    @pytest.mark.parametrize(
        "present", ["SRA_KB_GUARDRAIL_ID", "SRA_KB_GUARDRAIL_VERSION"], ids=["id", "version"]
    )
    def test_it_is_ignored_with_a_warning_that_the_knowledge_base_is_not_used(
        self, monkeypatch, caplog, present
    ):
        monkeypatch.delenv("SRA_KB_GUARDRAIL_ID", raising=False)
        monkeypatch.delenv("SRA_KB_GUARDRAIL_VERSION", raising=False)
        monkeypatch.setenv(present, "1")

        with caplog.at_level(logging.WARNING):
            assert resolve_kb_guardrail() is None

        assert "The knowledge base is not used without a guardrail" in caplog.text


_KB = "KB12345678"
_UNSET = None


class TestConfiguredResource:
    """The configured resource wins, and an argument naming a different one is refused.

    The argument comes from the model, so this is where injected text naming another knowledge
    base or bucket is stopped. Look-alike forms are refused rather than normalized: accepting them
    would widen what such text can reach.
    """

    @pytest.mark.parametrize(
        ("argument", "configured", "expected"),
        [
            (_KB, _KB, _KB),
            ("  " + _KB + " ", _KB, _KB),
            (_KB, " " + _KB + "\n", _KB),
            ("", _KB, _KB),
            # Unset or blank means the deployment configures nothing, so the argument is used.
            (" " + _KB + " ", _UNSET, _KB),
            (_KB, "   ", _KB),
            ("", _UNSET, ""),
        ],
        ids=[
            "same-id",
            "padded-argument",
            "padded-env-var",
            "empty-argument",
            "unset-env-var",
            "blank-env-var",
            "neither-set",
        ],
    )
    def test_the_resource_used(self, monkeypatch, argument, configured, expected):
        self._configure(monkeypatch, configured)

        assert configured_resource(argument, KNOWLEDGE_BASE_ID_ENV, "knowledge_base_id") == (
            expected,
            None,
        )

    @pytest.mark.parametrize(
        "argument",
        [
            _KB.lower(),
            f"arn:aws:bedrock:us-east-1:111122223333:knowledge-base/{_KB}",
            "KBOTHER000",
        ],
        ids=["lowercase", "arn-form", "another-id"],
    )
    def test_an_argument_naming_another_resource_is_refused(self, monkeypatch, argument):
        self._configure(monkeypatch, _KB)

        value, message = configured_resource(argument, KNOWLEDGE_BASE_ID_ENV, "knowledge_base_id")

        assert value == ""
        assert message is not None
        assert "knowledge_base_id" in message and KNOWLEDGE_BASE_ID_ENV in message

    @staticmethod
    def _configure(monkeypatch, configured):
        if configured is _UNSET:
            monkeypatch.delenv(KNOWLEDGE_BASE_ID_ENV, raising=False)
        else:
            monkeypatch.setenv(KNOWLEDGE_BASE_ID_ENV, configured)


class TestKbProvenance:
    """What an answer can say about which corpus it came from, and when.

    Absence is a reportable state here rather than something to paper over: guidance whose age
    cannot be established must not be presented as current.
    """

    def test_nothing_configured_is_reported_as_unknown(self, monkeypatch):
        monkeypatch.delenv("SRA_KB_PROVENANCE_PARAMETER", raising=False)
        assert kb_provenance() == {
            "status": "unknown",
            "state": "not_configured",
            "corpus_version": "unknown",
            "synced_at": "unknown",
            "age_days": None,
            # Not False: a corpus whose age cannot be established has not been shown to be fresh.
            "stale": None,
        }

    @pytest.mark.parametrize("variable", ["SRA_KB_CORPUS_VERSION", "SRA_KB_SYNCED_AT"])
    def test_the_removed_environment_variables_are_not_read(self, monkeypatch, variable):
        # A hand-set sync date never changes, so it reports a fresh corpus as stale, or an old one
        # as fresh, however the load is going. The parameter is the only provenance input.
        monkeypatch.delenv("SRA_KB_PROVENANCE_PARAMETER", raising=False)
        monkeypatch.setenv(variable, datetime.now(timezone.utc).isoformat())
        provenance = kb_provenance()
        assert provenance["corpus_version"] == "unknown"
        assert provenance["synced_at"] == "unknown"

    def test_a_complete_load_is_reported_with_its_age(self, monkeypatch):
        synced = datetime.now(timezone.utc) - timedelta(days=10, hours=2)
        published_provenance(monkeypatch, synced.isoformat(), corpus_version="abc123")
        assert kb_provenance() == {
            "status": "complete",
            "state": "complete",
            "corpus_version": "abc123",
            "synced_at": synced.isoformat(),
            "age_days": 10,
            # Past the seven-day default, against a sync that runs daily.
            "stale": True,
        }

    @pytest.mark.parametrize("status", ["in_progress", "failed", "", "uploaded"])
    def test_a_load_that_is_not_complete_reports_no_version_or_age(self, monkeypatch, status):
        # The document still names the corpus of a load that is running or broke partway, and the
        # knowledge base holds something else. Reporting its age would claim a fresh corpus over a
        # partial one. A status nobody defined is treated the same way, rather than as a success.
        synced = datetime.now(timezone.utc) - timedelta(days=1)
        published_provenance(monkeypatch, synced.isoformat(), status=status)
        provenance = kb_provenance()
        # The model is told the status is one of four values, so anything else is unknown.
        assert provenance["status"] == (
            status if status in ("in_progress", "failed") else "unknown"
        )
        assert provenance["state"] == (
            status if status in ("in_progress", "failed") else "unreadable"
        )
        assert provenance["corpus_version"] == "unknown"
        assert provenance["synced_at"] == "unknown"
        assert provenance["age_days"] is None
        assert provenance["stale"] is None

    @pytest.mark.parametrize("named", ["KB-OLD", ""], ids=["another", "none"])
    def test_a_document_about_another_knowledge_base_is_not_reported(self, monkeypatch, named):
        # The parameter outlives a stack delete, so after a redeploy under the same name it still
        # describes the old knowledge base, which a complete status would present as current.
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "KB-NEW")
        published_provenance(
            monkeypatch, datetime.now(timezone.utc).isoformat(), knowledge_base_id=named
        )

        provenance = kb_provenance()

        assert provenance["status"] == "unknown"
        # Another knowledge base's record says this one was never loaded. One naming none is from
        # before the field, so it says nothing either way.
        assert provenance["state"] == ("not_loaded" if named else "unreadable")
        assert provenance["corpus_version"] == "unknown"
        assert provenance["stale"] is None

    def test_the_knowledge_base_the_caller_queried_is_the_one_checked(self, monkeypatch):
        # A caller that passes its own id, with nothing configured, still gets the check.
        monkeypatch.delenv("SRA_KNOWLEDGE_BASE_ID", raising=False)
        published_provenance(
            monkeypatch, datetime.now(timezone.utc).isoformat(), knowledge_base_id="KB-OLD"
        )

        assert kb_provenance("KB-NEW")["status"] == "unknown"
        assert kb_provenance("KB-OLD")["status"] == "complete"

    def test_a_document_about_this_knowledge_base_is_reported(self, monkeypatch):
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "KB-NEW")
        published_provenance(
            monkeypatch, datetime.now(timezone.utc).isoformat(), knowledge_base_id="KB-NEW"
        )

        assert kb_provenance()["status"] == "complete"

    def test_a_z_suffixed_timestamp_is_read_too(self, monkeypatch):
        # The writers emit an offset, but everything else that emits ISO 8601 tends to emit Z, and
        # a provenance reader that rejected one of the two spellings would report a known load as
        # unknown.
        stamp = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        published_provenance(monkeypatch, stamp)
        assert kb_provenance()["age_days"] == 1

    def test_a_naive_timestamp_is_read_as_utc(self, monkeypatch):
        # Reading it as the reader's local zone would make the reported age depend on who asked.
        naive = (datetime.now(timezone.utc) - timedelta(days=2)).replace(tzinfo=None)
        published_provenance(monkeypatch, naive.isoformat())
        assert kb_provenance()["age_days"] == 2

    def test_an_unreadable_timestamp_gives_no_age_but_still_reports_what_it_says(self, monkeypatch):
        # The raw value is kept because an operator debugging this needs to see what was set; the
        # age is withheld because a stale corpus reported as fresh is the failure to avoid.
        published_provenance(monkeypatch, "last Tuesday")
        provenance = kb_provenance()
        assert provenance["synced_at"] == "last Tuesday"
        assert provenance["age_days"] is None

    def test_a_timestamp_in_the_future_is_not_a_negative_age(self, monkeypatch):
        # A clock disagreement between the writer and the reader is not something a customer can
        # act on, and "-1 days old" reads as a bug in the agent rather than in a clock.
        ahead = datetime.now(timezone.utc) + timedelta(days=5)
        published_provenance(monkeypatch, ahead.isoformat())
        assert kb_provenance()["age_days"] == 0


class TestProvenanceIsReadFromTheParameter:
    """The read itself: one SSM call, cached, and never able to fail a retrieval."""

    @pytest.fixture(autouse=True)
    def _no_cached_provenance(self, monkeypatch):
        """Reads are cached, so tests would otherwise see each other's answers."""
        monkeypatch.setenv("SRA_KB_PROVENANCE_PARAMETER", "/sra/kb/corpus-provenance")
        monkeypatch.setenv("SRA_KB_REGION", "us-west-2")
        # These documents name no knowledge base, so one configured in the developer's shell
        # would make every read report unknown.
        monkeypatch.delenv("SRA_KNOWLEDGE_BASE_ID", raising=False)
        clear_provenance_cache()
        yield
        clear_provenance_cache()

    def _reading(self, mock_boto3_client, value=None, error_code=None):
        """Make the mocked SSM client return this parameter value, or raise this error code.

        Args:
            mock_boto3_client: The patched boto3.client.
            value: The parameter value to return.
            error_code: The ClientError code to raise instead.

        Returns:
            The mocked SSM client.
        """
        mock_client = MagicMock()
        mock_boto3_client.return_value = mock_client
        if error_code:
            mock_client.get_parameter.side_effect = ClientError(
                {"Error": {"Code": error_code, "Message": error_code}}, "GetParameter"
            )
        else:
            mock_client.get_parameter.return_value = {"Parameter": {"Value": value}}
        return mock_client

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_document_is_read_from_the_parameter(self, mock_boto3_client):
        synced = datetime.now(timezone.utc) - timedelta(days=1)
        document = {
            "status": "complete",
            "corpus_version": "abc123",
            "synced_at": synced.isoformat(),
        }
        mock_client = self._reading(mock_boto3_client, json.dumps(document))

        provenance = kb_provenance()

        mock_client.get_parameter.assert_called_once_with(Name="/sra/kb/corpus-provenance")
        assert provenance["status"] == "complete"
        assert provenance["corpus_version"] == "abc123"
        assert provenance["age_days"] == 1
        assert provenance["stale"] is False

    @pytest.mark.parametrize(
        ("error_code", "state"),
        [
            # Only a load writes the parameter, so one that does not exist was never loaded.
            ("ParameterNotFound", "not_loaded"),
            # Says nothing about the load, only that the role may not read the record of it.
            ("AccessDeniedException", "access_denied"),
            # Expired credentials are not the missing grant the access-denied remedy names.
            ("ExpiredTokenException", "unreadable"),
            ("InternalServerError", "unreadable"),
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_failed_read_is_unknown_not_an_error(self, mock_boto3_client, error_code, state):
        """Provenance describes an answer; it is not part of one, so it cannot fail a retrieval."""
        self._reading(mock_boto3_client, error_code=error_code)

        provenance = kb_provenance()

        assert provenance["status"] == "unknown"
        assert provenance["state"] == state
        assert provenance["corpus_version"] == "unknown"
        assert provenance["stale"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_record_that_is_not_a_json_object_is_unreadable(self, mock_boto3_client):
        self._reading(mock_boto3_client, '["a", "list"]')

        assert kb_provenance()["state"] == "unreadable"

    @pytest.mark.parametrize(
        ("document", "expected", "reused_for"),
        [
            ({"status": "complete", "knowledge_base_id": "KB-1"}, "KB-1", 300),
            # No knowledge base to check against, so any complete record settles.
            ({"status": "complete", "knowledge_base_id": "KB-1"}, "", 300),
            ({"status": "complete", "knowledge_base_id": "KB-OLD"}, "KB-1", 30),
            ({"status": "in_progress", "knowledge_base_id": "KB-1"}, "KB-1", 30),
            (None, "KB-1", 30),
        ],
        ids=[
            "complete",
            "complete-with-nothing-to-check",
            "complete-for-another-knowledge-base",
            "in-progress",
            "not-found",
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_only_a_complete_record_about_this_knowledge_base_is_reused_for_long(
        self, mock_boto3_client, monkeypatch, document, expected, reused_for
    ):
        """Any other record is what the customer is changing, by loading or redeploying."""
        if document is None:
            mock_client = self._reading(mock_boto3_client, error_code="ParameterNotFound")
        else:
            mock_client = self._reading(mock_boto3_client, json.dumps(document))
        now = [1000.0]
        # The reader's own clock, so nothing else in the process sees this one.
        monkeypatch.setattr(parameters_module, "time", SimpleNamespace(monotonic=lambda: now[0]))
        kb_provenance(expected)

        now[0] = 1000.0 + reused_for - 1
        kb_provenance(expected)
        assert mock_client.get_parameter.call_count == 1

        now[0] = 1000.0 + reused_for
        kb_provenance(expected)
        assert mock_client.get_parameter.call_count == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_record_settled_for_one_knowledge_base_is_not_held_for_another(
        self, mock_boto3_client, monkeypatch
    ):
        mock_client = self._reading(
            mock_boto3_client, json.dumps({"status": "complete", "knowledge_base_id": "KB-A"})
        )
        now = [1000.0]
        monkeypatch.setattr(parameters_module, "time", SimpleNamespace(monotonic=lambda: now[0]))
        assert kb_provenance("KB-A")["state"] == "complete"

        now[0] = 1000.0 + 31
        # Past the short window, so KB-B's answer is read again rather than held for KB-A's 300s.
        assert kb_provenance("KB-B")["state"] == "not_loaded"
        assert mock_client.get_parameter.call_count == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_parameter_is_read_in_the_region_the_caller_queried(
        self, mock_boto3_client, monkeypatch
    ):
        monkeypatch.delenv("SRA_KB_REGION", raising=False)
        monkeypatch.setenv("AWS_REGION", "us-west-2")
        self._reading(mock_boto3_client, json.dumps({"status": "complete"}))

        kb_provenance(region="eu-west-1")

        assert mock_boto3_client.call_args.kwargs.get("region_name") == "eu-west-1"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_parameter_with_no_region_to_read_it_from_is_unreadable(
        self, mock_boto3_client, monkeypatch
    ):
        # The variable is set, so telling the customer to set it would be wrong.
        monkeypatch.delenv("SRA_KB_REGION", raising=False)
        monkeypatch.delenv("AWS_REGION", raising=False)

        assert kb_provenance()["state"] == "unreadable"
        mock_boto3_client.assert_not_called()

    def test_a_missing_region_is_warned_about_once_per_cache_window(self, monkeypatch, caplog):
        # Every retrieval reads provenance, so an uncached warning would repeat on each one.
        monkeypatch.delenv("SRA_KB_REGION", raising=False)
        monkeypatch.delenv("AWS_REGION", raising=False)

        with caplog.at_level(logging.WARNING):
            kb_provenance()
            kb_provenance()

        assert sum("no region is configured" in r.getMessage() for r in caplog.records) == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_parameter_that_is_not_json_is_ignored(self, mock_boto3_client):
        """Someone hand-editing the parameter must not be able to break every retrieval."""
        self._reading(mock_boto3_client, "not json at all")

        provenance = kb_provenance()
        assert provenance["corpus_version"] == "unknown"
        assert provenance["state"] == "unreadable"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_document_carrying_no_status_is_not_read_as_complete(self, mock_boto3_client):
        """The document a writer from before the status field leaves behind.

        Without a status there is no way to tell a finished load from one that broke partway, so it
        is reported as unknown until the next load rewrites it.
        """
        synced = datetime.now(timezone.utc) - timedelta(days=1)
        document = {"corpus_version": "abc123", "synced_at": synced.isoformat()}
        self._reading(mock_boto3_client, json.dumps(document))

        provenance = kb_provenance()

        assert provenance["status"] == "unknown"
        assert provenance["corpus_version"] == "unknown"
        assert provenance["age_days"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_complete_document_missing_its_time_has_no_age(self, mock_boto3_client):
        """A field the document does not carry is unknown, not filled in from anywhere else."""
        document = {"status": "complete", "corpus_version": "abc123"}
        self._reading(mock_boto3_client, json.dumps(document))

        provenance = kb_provenance()

        assert provenance["corpus_version"] == "abc123"
        assert provenance["synced_at"] == "unknown"
        assert provenance["age_days"] is None
        assert provenance["stale"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_failed_read_is_not_repeated_on_every_call(self, mock_boto3_client):
        """A failed read is reused within the short window rather than repeated on every call.

        kb_provenance runs on every retrieval and every plan, so an uncached failure paid a signed
        SSM round trip and a warning line on each.
        """
        mock_client = self._reading(mock_boto3_client, error_code="AccessDeniedException")

        first = kb_provenance()
        second = kb_provenance()
        third = kb_provenance()

        assert mock_client.get_parameter.call_count == 1
        # And the cached failure still reports honestly rather than turning into a stale success.
        for provenance in (first, second, third):
            assert provenance["corpus_version"] == "unknown"
            assert provenance["stale"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_parameter_is_read_once_and_then_cached(self, mock_boto3_client):
        """kb_provenance runs on every retrieval and every plan, so the read cannot be per-call."""
        document = {"status": "complete", "corpus_version": "abc123", "synced_at": ""}
        mock_client = self._reading(mock_boto3_client, json.dumps(document))

        kb_provenance()
        kb_provenance()
        kb_provenance()

        assert mock_client.get_parameter.call_count == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_parameter_configured_reads_nothing(self, mock_boto3_client, monkeypatch):
        """A deployment that never configured one must not attempt a call at all."""
        monkeypatch.delenv("SRA_KB_PROVENANCE_PARAMETER", raising=False)

        kb_provenance()

        mock_boto3_client.assert_not_called()


class TestWhenACorpusIsTooOldToPresentAsCurrent:
    """The judgement, not just the number.

    Reported because the number alone leaves the judgement to whoever is reading, and nobody thinks
    to make it. This is the failure that hides: a corpus nobody has reloaded, or a sync that has
    been failing for a month with nobody reading its dead-letter queue, leaves a knowledge base
    that still answers, confidently, and out of date.
    """

    def _synced(self, monkeypatch, days_ago):
        """Record a last-sync time this many days in the past.

        Args:
            monkeypatch: The pytest fixture.
            days_ago: How old the sync should be.
        """
        published_provenance(
            monkeypatch, (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
        )

    def test_a_corpus_within_the_window_is_not_stale(self, monkeypatch):
        self._synced(monkeypatch, 3)
        assert kb_provenance()["stale"] is False

    def test_a_corpus_past_the_window_is_stale(self, monkeypatch):
        self._synced(monkeypatch, 8)
        assert kb_provenance()["stale"] is True

    def test_the_boundary_day_is_not_yet_stale(self, monkeypatch):
        # Exactly at the threshold is within it. Seven days against a daily sync is already six
        # missed runs; calling the seventh late would make the warning fire a day early forever.
        self._synced(monkeypatch, 7)
        assert kb_provenance()["stale"] is False

    def test_an_unknown_age_is_not_reported_as_fresh(self, monkeypatch):
        # None rather than False, and the distinction is the point: "we could not tell" must not
        # read as "we checked and it is current", which is the same rule as never reporting an
        # unassessed check as a pass.
        published_provenance(monkeypatch, None)
        assert kb_provenance()["stale"] is None

    def test_the_window_is_the_deployments_to_set(self, monkeypatch):
        # A customer syncing weekly would find the default calling every corpus stale, and a warning
        # that is always on is one nobody reads.
        self._synced(monkeypatch, 8)
        monkeypatch.setenv("SRA_KB_STALE_AFTER_DAYS", "30")
        assert kb_provenance()["stale"] is False

    @pytest.mark.parametrize("configured", ["", "   ", "soon", "7.5", "-1"])
    def test_an_unusable_window_falls_back_rather_than_becoming_zero(self, monkeypatch, configured):
        # Zero would call every corpus stale, including one synced this morning, which is the same
        # noise as reporting none of them.
        monkeypatch.setenv("SRA_KB_STALE_AFTER_DAYS", configured)
        assert resolve_kb_stale_after_days() == 7

    def test_zero_is_accepted_from_a_deployment_that_means_it(self, monkeypatch):
        # Distinct from the unusable values above: someone who writes 0 is asking for every corpus
        # older than today to be flagged, which is a coherent thing to want.
        monkeypatch.setenv("SRA_KB_STALE_AFTER_DAYS", "0")
        assert resolve_kb_stale_after_days() == 0
