# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared activity-log record builder (_activity_log).

build_activity_record is the single definition of the ten-key activity-log record that both
log_activity and export_user_stories (and later the hook) emit. These tests pin the canonical
key set, the schema order, the microsecond timestamp format, and the null defaults — the
things every writer depends on staying identical.
"""

from datetime import datetime, timezone

from sra_agent_core.tools._activity_log import (
    _EVENT_TYPES,
    _OPTIONAL_FIELDS,
    build_activity_record,
)

_TS = datetime(2026, 7, 20, 14, 30, 1, 123456, tzinfo=timezone.utc)


class TestEventTypes:
    def test_has_the_fourteen_event_types(self):
        assert _EVENT_TYPES == {
            "session_start",
            "tool_call",
            "tool_error",
            "context_write",
            "assessment_start",
            "assessment_complete",
            "plan_start",
            "plan_complete",
            "export",
            "ingestion_start",
            "ingestion_complete",
            "context_reset",
            "uninstall",
            "out_of_scope",
        }


class TestBuildActivityRecord:
    def test_returns_exactly_the_ten_schema_keys_in_order(self):
        record = build_activity_record(
            event_type="session_start",
            summary="Session started.",
            session_id="sra-session-abc",
            timestamp=_TS,
        )
        assert list(record.keys()) == [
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
        ]

    def test_required_fields_are_populated(self):
        record = build_activity_record(
            event_type="assessment_start",
            summary="Assessment started.",
            session_id="sra-session-abc",
            timestamp=_TS,
        )
        assert record["event_type"] == "assessment_start"
        assert record["summary"] == "Assessment started."
        assert record["session_id"] == "sra-session-abc"

    def test_omitted_optionals_default_to_null(self):
        record = build_activity_record(
            event_type="session_start",
            summary="s",
            session_id="sid",
            timestamp=_TS,
        )
        for field in _OPTIONAL_FIELDS:
            assert record[field] is None

    def test_supplied_optionals_are_passed_through(self):
        record = build_activity_record(
            event_type="tool_call",
            summary="s",
            session_id="sid",
            timestamp=_TS,
            tool_name="describe_organization",
            tool_inputs={"region": "us-east-1"},
            tool_result_summary="12 accounts",
            workflow="assessment",
            account_id="111111111111",
            error=None,
        )
        assert record["tool_name"] == "describe_organization"
        assert record["tool_inputs"] == {"region": "us-east-1"}
        assert record["tool_result_summary"] == "12 accounts"
        assert record["workflow"] == "assessment"
        assert record["account_id"] == "111111111111"
        assert record["error"] is None

    def test_timestamp_is_microsecond_precision(self):
        """Fixed microsecond precision so writers never diverge on format and a zero-microsecond
        instant is not silently shortened (which would sort ahead of sub-second-later lines)."""
        zero_micro = datetime(2026, 7, 20, 14, 30, 1, 0, tzinfo=timezone.utc)
        record = build_activity_record(
            event_type="session_start",
            summary="s",
            session_id="sid",
            timestamp=zero_micro,
        )
        assert record["timestamp"] == "2026-07-20T14:30:01.000000+00:00"

    def test_does_not_redact(self):
        """Redaction is the caller's responsibility; the builder passes tool_inputs through
        verbatim (log_activity redacts before calling in)."""
        record = build_activity_record(
            event_type="tool_call",
            summary="s",
            session_id="sid",
            timestamp=_TS,
            tool_inputs={"password": "hunter2"},
        )
        assert record["tool_inputs"] == {"password": "hunter2"}
