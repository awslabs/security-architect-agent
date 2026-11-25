# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the Strands ToolMetricsHook that measures agent-path tool calls."""

import json
from types import SimpleNamespace

import pytest

from sra_agent_core.agents.observability_hook import ToolMetricsHook, _unwrap_response
from sra_agent_core.helpers import set_activity_sink, set_correlation_id, set_metric_sink
from sra_agent_core.helpers.observability import _correlation_id


@pytest.fixture(autouse=True)
def _reset_observability():
    """Reset the correlation id and the metric and activity sinks around each test."""
    token = _correlation_id.set(None)
    set_metric_sink(None)
    set_activity_sink(None)
    yield
    set_metric_sink(None)
    set_activity_sink(None)
    _correlation_id.reset(token)


def _collecting_sink():
    """Return a (sink, records) pair whose sink appends each metric to records."""
    records = []
    return (lambda metric: records.append(metric)), records


def _tool(name):
    """A stand-in for a Strands AgentTool exposing just the tool_name the hook reads."""
    return SimpleNamespace(tool_name=name)


def _strands_result(response):
    """Wrap a ToolResponse the way Strands does: JSON-encoded into content[0]['text']."""
    return {
        "toolUseId": "u1",
        "status": "success",
        "content": [{"text": json.dumps(response)}],
    }


def _before(tool_use_id="u1"):
    """A fake BeforeToolCallEvent carrying only tool_use."""
    return SimpleNamespace(tool_use={"toolUseId": tool_use_id})


def _after(tool_name, response=None, exception=None, tool_use_id="u1"):
    """A fake AfterToolCallEvent with the attributes the hook reads."""
    result = _strands_result(response) if response is not None else {"content": []}
    return SimpleNamespace(
        tool_use={"toolUseId": tool_use_id},
        selected_tool=_tool(tool_name) if tool_name is not None else None,
        result=result,
        exception=exception,
    )


class TestUnwrapResponse:
    """Tests for recovering the ToolResponse from a Strands ToolResult."""

    def test_unwraps_json_text(self):
        """The JSON-encoded ToolResponse in content[0]['text'] is decoded back to a dict."""
        event = _after("t", response={"status": "success", "data": {"region": "us-east-1"}})
        assert _unwrap_response(event) == {"status": "success", "data": {"region": "us-east-1"}}

    def test_no_content_returns_none(self):
        """A result with no content yields None (nothing to decode)."""
        event = _after("t", response=None)
        assert _unwrap_response(event) is None

    def test_non_json_text_returns_none(self):
        """Non-JSON text yields None rather than raising."""
        event = SimpleNamespace(result={"content": [{"text": "not json"}]})
        assert _unwrap_response(event) is None


class TestToolMetricsHook:
    """Tests for metric emission across before/after events."""

    def _run(self, event_before, event_after):
        """Register the hook, dispatch a before/after pair, return collected records."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)
        hook = ToolMetricsHook()
        hook._on_before(event_before)
        hook._on_after(event_after)
        return records

    def test_success_metric(self):
        """A successful agent tool call emits status/region from the unwrapped response."""
        response = {"status": "success", "data": {"region": "us-west-2", "configured": True}}
        records = self._run(_before(), _after("check_config_status", response=response))
        assert len(records) == 1
        assert records[0]["tool_name"] == "check_config_status"
        assert records[0]["status"] == "success"
        assert records[0]["region"] == "us-west-2"
        assert records[0]["latency_ms"] >= 0

    def test_error_metric(self):
        """An error ToolResponse surfaces its error_type."""
        response = {"status": "error", "error_type": "access_denied", "message": "no"}
        records = self._run(_before(), _after("check_config_aggregator", response=response))
        assert records[0]["status"] == "error"
        assert records[0]["error_type"] == "access_denied"

    def test_exception_metric(self):
        """A tool that raised (exception on the event) records status=exception."""
        records = self._run(_before(), _after("check_config_status", exception=ValueError("boom")))
        assert records[0]["status"] == "exception"
        assert records[0]["error_type"] == "ValueError"

    def test_correlation_id_propagates(self):
        """The session correlation id set before the call reaches the metric."""
        set_correlation_id("sess-9")
        records = self._run(
            _before(), _after("check_config_status", response={"status": "success", "data": {}})
        )
        assert records[0]["correlation_id"] == "sess-9"

    def test_emits_activity_record_with_tool_name_and_bound_inputs(self):
        """The hook emits a ToolActivity (not just a metric): the tool name and its input bound to
        parameter names, so the agent path is covered if the hook is ever registered."""
        activities: list = []
        set_activity_sink(activities.append)
        hook = ToolMetricsHook()
        event = SimpleNamespace(
            tool_use={"toolUseId": "u1", "input": {"region": "us-east-1"}},
            selected_tool=_tool("check_config_status"),
            result=_strands_result({"status": "success", "data": {"message": "ok"}}),
            exception=None,
        )
        hook._on_after(event)
        assert len(activities) == 1
        assert activities[0]["tool_name"] == "check_config_status"
        assert activities[0]["tool_inputs"] == {"region": "us-east-1"}

    def test_activity_is_emitted_even_when_the_metric_emit_raises(self, monkeypatch):
        """The audit record must survive a metric-emit failure: the hook emits the activity first,
        so a raising emit_tool_metric can't silently drop the record (a compliance gap)."""
        import sra_agent_core.agents.observability_hook as hook_mod

        def boom(**kwargs):
            raise RuntimeError("metric emit down")

        monkeypatch.setattr(hook_mod, "emit_tool_metric", boom)
        activities: list = []
        set_activity_sink(activities.append)
        hook = ToolMetricsHook()
        hook._on_after(_after("check_config_status", response={"status": "success", "data": {}}))
        assert len(activities) == 1
        assert activities[0]["tool_name"] == "check_config_status"

    def test_missing_start_records_zero_latency(self):
        """An after event with no matching before (unknown id) records latency 0, not a crash."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)
        hook = ToolMetricsHook()
        hook._on_after(_after("check_config_status", response={"status": "success", "data": {}}))
        assert records[0]["latency_ms"] == 0

    def test_missing_tool_records_unknown(self):
        """A None selected_tool (tool lookup failed) records status unknown for the name."""
        records = self._run(_before(), _after(None, response={"status": "success", "data": {}}))
        assert records[0]["tool_name"] == "unknown"

    def test_register_hooks_subscribes(self):
        """register_hooks adds callbacks for the before and after events."""
        calls = []
        registry = SimpleNamespace(add_callback=lambda event, cb: calls.append(event.__name__))
        ToolMetricsHook().register_hooks(registry)
        assert "BeforeToolCallEvent" in calls
        assert "AfterToolCallEvent" in calls

    def test_inflight_map_is_bounded(self):
        """Abandoned before-without-after entries can't grow the map past the cap."""
        from sra_agent_core.agents.observability_hook import _MAX_INFLIGHT

        hook = ToolMetricsHook()
        # Fire many before-events with no matching after (simulates cancelled/abandoned calls).
        for i in range(_MAX_INFLIGHT + 50):
            hook._on_before(_before(tool_use_id=f"u{i}"))
        assert len(hook._starts) <= _MAX_INFLIGHT
