# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.tools._metric_sink - the .sra/metrics.jsonl writer.

Two shapes share one file, so the tests that matter are the ones about telling them apart and about
the sink never being able to break the call it is measuring.
"""

import json

from sra_agent_core.helpers import ToolMetric, set_correlation_id, set_metric_sink
from sra_agent_core.tools._context_io import _METRICS_FILE, SESSION_FILES, get_sra_dir
from sra_agent_core.tools._metric_sink import (
    RECORD_RUN_SUMMARY,
    RECORD_TOOL_METRIC,
    append_run_summary,
    install_metric_sink,
)


def _metric(**overrides):
    """A ToolMetric with every field set, so a test overrides only what it is about."""
    metric = ToolMetric(
        tool_name="check_securityhub_status",
        status="success",
        error_type=None,
        region="us-east-1",
        latency_ms=42,
        correlation_id="cid-1",
        invoked_by=None,
        run_id=None,
    )
    metric.update(overrides)  # type: ignore[typeddict-item]
    return metric


def _lines(tmp_path):
    """Every record written to the metrics file, parsed."""
    target = get_sra_dir(str(tmp_path)) / _METRICS_FILE
    if not target.exists():
        return []
    return [json.loads(line) for line in target.read_text().splitlines() if line.strip()]


class TestToolMetricRecords:
    """One record per tool call, carrying the latency that was already being measured."""

    def test_a_tool_call_is_written_with_its_latency(self, tmp_path):
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import emit_tool_metric

            set_correlation_id("run-7")
            emit_tool_metric(
                tool_name="get_guardduty_status",
                status="success",
                latency_ms=17,
                region="us-west-2",
            )
        finally:
            set_metric_sink(None)
        (record,) = _lines(tmp_path)
        assert record["record_type"] == RECORD_TOOL_METRIC
        assert record["tool_name"] == "get_guardduty_status"
        assert record["latency_ms"] == 17
        assert record["region"] == "us-west-2"
        assert record["session_id"] == "run-7"
        assert record["run_id"] is None

    def test_a_tool_call_inside_a_run_records_the_run(self, tmp_path):
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import emit_tool_metric, run_scope

            with run_scope() as run_id:
                emit_tool_metric(tool_name="get_guardduty_status", status="success", latency_ms=1)
        finally:
            set_metric_sink(None)
        (record,) = _lines(tmp_path)
        assert record["run_id"] == run_id

    def test_a_direct_call_records_a_null_invoker(self, tmp_path):
        """``select(.invoked_by == null)`` is how the agent's own calls are counted."""
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import _emit

            _emit(_metric())
        finally:
            set_metric_sink(None)

        (record,) = _lines(tmp_path)
        assert record["invoked_by"] is None

    def test_a_call_made_on_an_operations_behalf_records_its_invoker(self, tmp_path):
        """The assessment's lookups, which emit metrics by design and are not agent-initiated."""
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import _emit

            _emit(_metric(invoked_by="run_gap_analysis"))
        finally:
            set_metric_sink(None)

        (record,) = _lines(tmp_path)
        assert record["invoked_by"] == "run_gap_analysis"

    def test_an_error_records_its_error_type(self, tmp_path):
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import _emit

            _emit(_metric(status="error", error_type="throttled", region=None))
        finally:
            set_metric_sink(None)
        (record,) = _lines(tmp_path)
        assert record["status"] == "error"
        assert record["error_type"] == "throttled"

    def test_a_missing_correlation_id_records_as_empty_rather_than_null(self, tmp_path):
        """``session_id`` is what a reader selects one run by, so it is always a string."""
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import _emit

            _emit(_metric(correlation_id=None))
        finally:
            set_metric_sink(None)
        (record,) = _lines(tmp_path)
        assert record["session_id"] == ""


class TestRunSummaryRecords:
    """One record per assessment, distinguishable from the per-call ones in the same file."""

    def test_a_summary_is_written_under_its_own_record_type(self, tmp_path):
        set_correlation_id("run-9")
        assert (
            append_run_summary(str(tmp_path), {"elapsed_seconds": 12.5, "api_calls": 300}) is None
        )
        (record,) = _lines(tmp_path)
        assert record["record_type"] == RECORD_RUN_SUMMARY
        assert record["elapsed_seconds"] == 12.5
        assert record["api_calls"] == 300
        assert record["session_id"] == "run-9"
        assert record["run_id"] is None

    def test_a_summary_inside_a_run_records_the_run(self, tmp_path):
        from sra_agent_core.helpers.observability import run_scope

        with run_scope() as run_id:
            append_run_summary(str(tmp_path), {"elapsed_seconds": 1.0})
        (record,) = _lines(tmp_path)
        assert record["run_id"] == run_id

    def test_both_shapes_coexist_and_stay_separable(self, tmp_path):
        """The pair is only useful joined, which is why they share a file rather than two."""
        install_metric_sink(str(tmp_path))
        try:
            from sra_agent_core.helpers.observability import _emit

            _emit(_metric())
        finally:
            set_metric_sink(None)
        append_run_summary(str(tmp_path), {"elapsed_seconds": 1.0})
        records = _lines(tmp_path)
        assert [r["record_type"] for r in records] == [RECORD_TOOL_METRIC, RECORD_RUN_SUMMARY]

    def test_an_unresolvable_directory_is_reported_rather_than_raised(self):
        """The runner reports the write error; it does not fail a finished assessment over it."""
        assert append_run_summary("\0not-a-directory", {"elapsed_seconds": 1.0}) is not None


class TestInstallation:
    """Installing the sink must not be able to take the session down with it."""

    def test_a_bad_working_directory_leaves_the_sink_uninstalled(self, tmp_path):
        install_metric_sink("\0not-a-directory")
        # No sink installed means the emit falls back to logging rather than raising.
        from sra_agent_core.helpers.observability import _emit

        _emit(_metric())
        assert _lines(tmp_path) == []

    def test_metrics_are_not_session_state(self, tmp_path):
        """reset_sra_state clears SESSION_FILES; a run's timings outlive the findings it produced.

        Someone asking why a run was slow is usually asking after they have thrown the findings
        away, so the metrics file is deliberately not in that set.
        """
        assert _METRICS_FILE not in SESSION_FILES
