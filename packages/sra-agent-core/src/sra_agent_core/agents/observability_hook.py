# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands hook that emits a tool metric and an activity record for every agent tool call.

The MCP path measures direct tool calls via ``helpers.observe_call``, but tools invoked by a
Strands ``Agent`` (e.g. during gap analysis) never pass through that seam. This HookProvider
closes that gap: registered on the Agent, it times each tool call via BeforeToolCallEvent /
AfterToolCallEvent and emits the same ``ToolMetric`` and ``ToolActivity`` through the shared
``helpers.emit_tool_metric`` / ``helpers.emit_tool_activity``, so this path stays correlatable
with the others. It is not registered today; if it is, activity logging already covers it.

Kept in the agents package (not helpers) so the strands dependency stays out of the
strands-free helpers layer.
"""

import json
import logging
import time
from collections import OrderedDict
from typing import Any

from strands.hooks import (
    AfterToolCallEvent,
    BeforeToolCallEvent,
    HookProvider,
    HookRegistry,
)

from sra_agent_core.helpers import (
    STATUS_EXCEPTION,
    STATUS_UNKNOWN,
    emit_tool_activity,
    emit_tool_metric,
    error_type_of,
    region_of,
    status_of,
)

logger = logging.getLogger(__name__)

# Cap on concurrently in-flight tool-call start times, so an abandoned before-without-after
# entry can't accumulate unbounded. Well above realistic per-session tool concurrency.
_MAX_INFLIGHT = 256


def _unwrap_response(event: AfterToolCallEvent) -> Any:
    """Recover the tool's ToolResponse dict from a Strands ToolResult.

    Strands wraps a non-(status+content) return by JSON-encoding it into
    ``result["content"][0]["text"]`` and hardcoding ToolResult.status to "success", so the
    real status/region/error live in that JSON, not on the ToolResult. This decodes it back
    to the ToolResponse dict; returns None when there is nothing decodable.

    Args:
        event: The AfterToolCallEvent carrying the Strands ToolResult.

    Returns:
        The decoded ToolResponse dict, or None.
    """
    result = event.result
    if not isinstance(result, dict):
        return None
    content = result.get("content")
    # content is a list of content blocks; guard against any other shape rather than assume.
    if not isinstance(content, list) or not content:
        return None
    text = content[0].get("text") if isinstance(content[0], dict) else None
    if not isinstance(text, str):
        return None
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


class ToolMetricsHook(HookProvider):
    """Emits one ToolMetric per agent tool call, timed across the before/after events.

    Timing is keyed by toolUseId because Strands may run tools concurrently, so a single
    start timestamp on the hook would be wrong; each in-flight call is tracked by its id.
    """

    def __init__(self) -> None:
        """Initialize with an empty in-flight start-time map keyed by toolUseId."""
        self._starts: "OrderedDict[str, float]" = OrderedDict()

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        """Subscribe to the before/after tool-call events.

        Args:
            registry: The agent's hook registry.
            **kwargs: Accepted for forward compatibility with the HookProvider protocol.
        """
        registry.add_callback(BeforeToolCallEvent, self._on_before)
        registry.add_callback(AfterToolCallEvent, self._on_after)

    def _on_before(self, event: BeforeToolCallEvent) -> None:
        """Record the start time for this tool call, keyed by toolUseId.

        Args:
            event: The BeforeToolCallEvent.
        """
        tool_use_id = event.tool_use.get("toolUseId", "")
        self._starts[tool_use_id] = time.perf_counter()
        # Bound the map: if a tool fires _on_before but never _on_after (cancellation, agent
        # interruption), its entry would otherwise linger. Evict the oldest beyond the cap.
        while len(self._starts) > _MAX_INFLIGHT:
            self._starts.popitem(last=False)

    def _on_after(self, event: AfterToolCallEvent) -> None:
        """Emit the metric and the activity record for a completed tool call.

        Derives status/error_type/region from the tool's own ToolResponse (unwrapped from the
        Strands ToolResult), or records an exception when the tool raised, and emits the matching
        activity record from the tool's input. Never raises: a failure must not disrupt the agent.

        Args:
            event: The AfterToolCallEvent.
        """
        tool_use_id = event.tool_use.get("toolUseId", "")
        start = self._starts.pop(tool_use_id, None)
        latency_ms = int((time.perf_counter() - start) * 1000) if start is not None else 0
        tool = event.selected_tool
        tool_name = tool.tool_name if tool is not None else STATUS_UNKNOWN

        tool_input = event.tool_use.get("input") if isinstance(event.tool_use, dict) else None
        tool_args = tool_input if isinstance(tool_input, dict) else {}
        try:
            # Emit the activity record BEFORE the metric: emit_tool_activity self-guards, so a
            # failure in the metric emit can't skip it and silently drop the audit record (a
            # dropped record is a compliance gap). The metric is best-effort by comparison.
            if event.exception is not None:
                emit_tool_activity(
                    tool, (), tool_args, exception=event.exception, tool_name=tool_name
                )
                emit_tool_metric(
                    tool_name=tool_name,
                    status=STATUS_EXCEPTION,
                    latency_ms=latency_ms,
                    error_type=type(event.exception).__name__,
                )
                return
            response = _unwrap_response(event)
            emit_tool_activity(tool, (), tool_args, result=response, tool_name=tool_name)
            emit_tool_metric(
                tool_name=tool_name,
                status=status_of(response) if response is not None else STATUS_UNKNOWN,
                latency_ms=latency_ms,
                error_type=error_type_of(response),
                region=region_of(response),
            )
        except Exception:  # observability must never break the agent
            logger.warning("tool metrics hook failed for %s", tool_name, exc_info=True)
