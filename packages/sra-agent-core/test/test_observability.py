# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the observability helper - correlation IDs and the observe_tool metrics decorator."""

import concurrent.futures
import contextvars
from typing import Optional

import pytest
from botocore.exceptions import ClientError

import sra_agent_core.helpers.observability as obs
from sra_agent_core.helpers import (
    ErrorType,
    get_correlation_id,
    observe_call,
    observe_tool,
    safe_call,
    set_activity_sink,
    set_correlation_id,
    set_metric_sink,
)
from sra_agent_core.helpers.observability import (
    _bind_inputs,
    _correlation_id,
    attributed_to,
    current_attribution,
)


@pytest.fixture(autouse=True)
def _reset_observability():
    """Reset the correlation id and the metric and activity sinks around every test.

    The correlation id lives in a contextvar and the sinks in module globals, so a test that
    sets any of them could leak into the next; this restores all three.
    """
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


class TestCorrelationId:
    """Tests for set_correlation_id / get_correlation_id."""

    def test_none_by_default(self):
        """No correlation id is set until one is requested."""
        assert get_correlation_id() is None

    def test_generates_when_omitted(self):
        """set_correlation_id() with no argument generates and returns a new id."""
        cid = set_correlation_id()
        assert cid
        assert get_correlation_id() == cid

    def test_uses_supplied_id(self):
        """A supplied id is stored and returned verbatim."""
        assert set_correlation_id("abc123") == "abc123"
        assert get_correlation_id() == "abc123"

    def test_isolated_across_contexts(self):
        """Correlation ids set in a copied context do not leak back to the parent."""
        set_correlation_id("parent")

        def _child():
            set_correlation_id("child")
            return get_correlation_id()

        ctx = contextvars.copy_context()
        assert ctx.run(_child) == "child"
        # Parent context is unaffected by the child's set.
        assert get_correlation_id() == "parent"


class TestObserveToolMetrics:
    """Tests for the observe_tool decorator's emitted metrics."""

    def test_success_metric_fields(self):
        """A successful call emits status=success and no error_type, preserving the result."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"status": "success", "data": {}}

        result = my_tool()
        assert result == {"status": "success", "data": {}}
        assert len(records) == 1
        metric = records[0]
        assert metric["tool_name"] == "my_tool"
        assert metric["status"] == "success"
        assert metric["error_type"] is None
        assert metric["latency_ms"] >= 0

    def test_error_metric_captures_error_type(self):
        """An error response surfaces its error_type in the metric."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"status": "error", "error_type": "access_denied", "message": "no"}

        my_tool()
        assert records[0]["status"] == "error"
        assert records[0]["error_type"] == "access_denied"

    def test_error_without_error_type_is_none(self):
        """An error response missing error_type records None rather than an empty string."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"status": "error"}

        my_tool()
        assert records[0]["error_type"] is None

    def test_non_dict_result_status_unknown(self):
        """A tool returning a non-dict records status=unknown (defensive; tools return dicts)."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return "not-a-dict"

        assert my_tool() == "not-a-dict"
        assert records[0]["status"] == "unknown"
        assert records[0]["error_type"] is None

    def test_dict_without_status_unknown(self):
        """A dict result lacking a status key records status=unknown."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"data": 1}

        my_tool()
        assert records[0]["status"] == "unknown"

    def test_exception_metric_and_reraise(self):
        """A raised exception records status=exception with the exception type, re-raised."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            raise ValueError("boom")

        with pytest.raises(ValueError, match="boom"):
            my_tool()
        assert records[0]["status"] == "exception"
        # error_type carries the exception class (matches the agent hook's exception path).
        assert records[0]["error_type"] == "ValueError"

    def test_correlation_id_attached(self):
        """The current session correlation id is attached to the metric."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)
        set_correlation_id("sess-1")

        @observe_tool
        def my_tool():
            return {"status": "success", "data": {}}

        my_tool()
        assert records[0]["correlation_id"] == "sess-1"

    def test_preserves_name_and_docstring(self):
        """functools.wraps keeps the tool's name and docstring (the LLM-facing schema)."""

        @observe_tool
        def my_tool():
            """Tool docstring."""
            return {"status": "success", "data": {}}

        assert my_tool.__name__ == "my_tool"
        assert my_tool.__doc__ == "Tool docstring."

    def test_passes_through_arguments(self):
        """Positional and keyword arguments reach the wrapped tool."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool(a, b=0):
            return {"status": "success", "data": a + b}

        assert my_tool(2, b=3)["data"] == 5
        assert records[0]["tool_name"] == "my_tool"

    def test_region_captured_from_success_data(self):
        """The region under a success response's data is recorded in the metric."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"status": "success", "data": {"region": "us-east-1", "configured": True}}

        my_tool()
        assert records[0]["region"] == "us-east-1"

    def test_region_none_when_absent(self):
        """Region is None when the result carries no region (e.g. an error or no data)."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            return {"status": "error", "error_type": "throttled", "message": "slow down"}

        my_tool()
        assert records[0]["region"] is None


class TestObserveCall:
    """Tests for the observe_call primitive used at dynamically-resolved call sites."""

    def test_runs_and_emits(self):
        """observe_call runs the function, returns its result, and emits one metric."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        def my_tool(x):
            return {"status": "success", "data": {"region": "eu-west-1", "value": x}}

        result = observe_call(my_tool, 5)
        assert result["data"]["value"] == 5
        assert records[0]["tool_name"] == "my_tool"
        assert records[0]["status"] == "success"
        assert records[0]["region"] == "eu-west-1"

    def test_missing_name_falls_back(self):
        """A callable without __name__ records the unnamed sentinel rather than raising."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        class Callable:
            def __call__(self):
                return {"status": "success", "data": {}}

        observe_call(Callable())
        assert records[0]["tool_name"] == "<unnamed>"
        # tool_name stays distinct from the status dimension.
        assert records[0]["tool_name"] != records[0]["status"]

    def test_metric_and_activity_agree_on_tool_name(self):
        """observe_call emits a metric and an activity for one call; both carry the same tool_name
        (the metric's name is passed to the activity) so the two trails correlate — even for a tool
        whose Strands tool_name differs from __name__."""
        metric_sink, metrics = _collecting_sink()
        set_metric_sink(metric_sink)
        activities: list = []
        set_activity_sink(activities.append)  # the autouse fixture clears it after the test

        def impl():
            return {"status": "success", "data": {}}

        impl.tool_name = "sra_custom"  # differs from __name__ "impl"
        observe_call(impl)
        assert metrics[0]["tool_name"] == activities[0]["tool_name"]

    def test_reentrancy_guard_emits_one_metric_for_observe_tool_via_wrapper(self):
        """An @observe_tool tool reached through an outer observe_call (the MCP wrapper path) emits
        one metric, not two — the re-entrancy guard suppresses the inner emit."""
        sink, metrics = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def inner(region: str = "") -> dict:
            return {"status": "success", "data": {}}

        observe_call(inner, region="us-east-1")
        assert len(metrics) == 1

    def test_real_safe_call_error_records_wire_value(self):
        """A genuine safe_call error (ErrorType enum member) records its wire value.

        safe_call stores the ErrorType enum, not its .value; str(enum) would be
        'ErrorType.ACCESS_DENIED'. This pipes a real safe_call error result through so the
        enum path is exercised and error_type == 'access_denied', not the enum repr.
        """
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        def denied_client(_c: object) -> object:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "DescribeHub"
            )

        def failing_tool() -> object:
            # A real tool return: safe_call classifies the error and stores the enum member.
            return safe_call("securityhub", "us-east-1", "describe_hub", denied_client)

        observe_call(failing_tool)
        assert records[0]["status"] == "error"
        assert records[0]["error_type"] == "access_denied"
        assert records[0]["error_type"] != str(ErrorType.ACCESS_DENIED)

    def test_exception_records_exception_type(self):
        """A raised tool records status=exception with the exception class, re-raised."""
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        def boom() -> object:
            raise ValueError("kaboom")

        with pytest.raises(ValueError, match="kaboom"):
            observe_call(boom)
        assert records[0]["status"] == "exception"
        assert records[0]["error_type"] == "ValueError"

    def test_emit_failure_does_not_mask_result(self, monkeypatch):
        """If metric emission raises, the tool's real return value is still returned."""

        # Install a sink that raises only for the metric path is not enough (sink errors are
        # already caught in _emit); force emit_tool_metric itself to raise via a broken sink
        # AND a get_correlation_id that raises is overkill, so patch emit to raise.
        #
        # boom_emit mirrors emit_tool_metric's real signature rather than taking **kwargs, so
        # the substitution is type-compatible and needs no assignment suppression, a stub
        # that drifts from the real signature is now a type error instead of a silenced one.
        def boom_emit(
            tool_name: str,
            status: str,
            latency_ms: int,
            error_type: Optional[str] = None,
            region: Optional[str] = None,
        ) -> None:
            raise RuntimeError("emit exploded")

        # monkeypatch restores the original even if the assertion below fails.
        monkeypatch.setattr(obs, "emit_tool_metric", boom_emit)
        result = observe_call(lambda: {"status": "success", "data": {"ok": True}})
        assert result == {"status": "success", "data": {"ok": True}}


class TestMetricSink:
    """Tests for sink installation and the logging fallback."""

    def test_logs_when_no_sink(self, caplog):
        """With no sink installed, the metric is logged instead of dropped."""
        import logging

        @observe_tool
        def my_tool():
            return {"status": "success", "data": {}}

        with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.observability"):
            my_tool()
        assert any("tool_metric" in r.message for r in caplog.records)

    def test_sink_exception_does_not_break_call(self, caplog):
        """A sink that raises is caught; the tool result is still returned."""

        def bad_sink(_metric):
            raise RuntimeError("sink down")

        set_metric_sink(bad_sink)

        @observe_tool
        def my_tool():
            return {"status": "success", "data": 7}

        assert my_tool()["data"] == 7
        assert any("metric sink raised" in r.message for r in caplog.records)


class TestBindInputs:
    """_bind_inputs maps a call's args to parameter names for a readable tool_inputs."""

    def test_binds_positional_args_to_parameter_names(self):
        def tool(region="", account_id=""):
            return None

        assert _bind_inputs(tool, ("us-east-1",), {"account_id": "1"}) == {
            "region": "us-east-1",
            "account_id": "1",
        }

    def test_falls_back_to_positional_names_when_signature_cannot_bind(self):
        """Too many positional args make bind_partial raise TypeError; inputs fall back to argN."""

        def tool(region=""):
            return None

        assert _bind_inputs(tool, ("a", "b", "c"), {}) == {"arg0": "a", "arg1": "b", "arg2": "c"}

    def test_falls_back_when_signature_raises_value_error(self, monkeypatch):
        """inspect.signature can raise ValueError (a callable with no inspectable signature); the
        fallback covers that arm too, not just bind_partial's TypeError."""
        import sra_agent_core.helpers.observability as obs

        def no_signature(fn):
            raise ValueError("no signature found")

        monkeypatch.setattr(obs, "_signature", no_signature)

        def tool(region=""):
            return None

        assert _bind_inputs(tool, ("a",), {"account_id": "1"}) == {"arg0": "a", "account_id": "1"}


class TestInvokedByAttribution:
    """Separating tools the caller chose to call from tools called on an operation's behalf.

    sra_run_gap_analysis calls the assessment directly, so each AWS lookup it makes emits its own
    metric, which helps diagnose a slow run. Without a mark, those lookups would look like calls the
    agent chose to make, and the metrics could not say how many tools the agent called itself.

    The lookups are marked rather than suppressed, so both counts remain available.
    """

    def test_a_direct_call_is_not_attributed(self):
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            """A tool the caller invoked itself.

            Returns:
                A success response.
            """
            return {"status": "success", "data": {}}

        my_tool()

        assert records[0]["invoked_by"] is None

    def test_a_call_inside_an_attributed_span_names_its_invoker(self):
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            """A tool invoked by an operation rather than by the caller.

            Returns:
                A success response.
            """
            return {"status": "success", "data": {}}

        with attributed_to("run_gap_analysis"):
            my_tool()

        assert records[0]["invoked_by"] == "run_gap_analysis"

    def test_the_attribution_propagates_into_a_fan_out(self):
        """The reason this is a contextvar: the assessment's lookups run in worker threads.

        ``copy_context().run`` copies the binding, so a lookup marks itself correctly whichever
        worker it lands on and nothing has to be threaded through the evidence layer to say who
        asked. A plain submit would leave a fan-out's calls looking agent-initiated.
        """
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            """A tool invoked from a worker thread.

            Returns:
                A success response.
            """
            return {"status": "success", "data": {}}

        with attributed_to("run_gap_analysis"):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(contextvars.copy_context().run, my_tool) for _ in range(4)]
                for future in futures:
                    future.result()

        assert len(records) == 4
        assert {record["invoked_by"] for record in records} == {"run_gap_analysis"}

    def test_the_attribution_is_reset_after_the_span(self):
        sink, records = _collecting_sink()
        set_metric_sink(sink)

        @observe_tool
        def my_tool():
            """A tool called inside and then outside the span.

            Returns:
                A success response.
            """
            return {"status": "success", "data": {}}

        with attributed_to("run_gap_analysis"):
            my_tool()
        my_tool()

        assert [record["invoked_by"] for record in records] == ["run_gap_analysis", None]

    def test_a_raising_body_still_resets_the_attribution(self):
        """A failed assessment must not leave its name on whatever the process does next."""
        try:
            with attributed_to("run_gap_analysis"):
                raise RuntimeError("boom")
        except RuntimeError:
            pass

        assert current_attribution() is None

    def test_nesting_replaces_rather_than_stacks(self):
        """The outermost operation is what a reader cares about, and keeps the filter depth-free."""
        with attributed_to("outer"):
            with attributed_to("inner"):
                assert current_attribution() == "inner"
            assert current_attribution() == "outer"
