# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Persists tool latencies and run summaries to .sra/metrics.jsonl.

NOT exposed as @tool functions. ``helpers.observability`` already measures a ``latency_ms`` for
every tool call and hands it to whatever ``set_metric_sink`` installed; until this module existed
nothing installed one, so every measurement went to a log line and was gone. This is the sink, and
it is the whole of what makes wall-clock claims checkable after the fact rather than watchable
while they happen.

Two record shapes share the file, told apart by ``record_type``:

* ``tool_metric`` -- one per tool call, from the metric sink. The per-lookup latency behind a run's
  total, carrying region and status so a slow run can be attributed to a service, a region or a
  failure mode rather than only to a number.
* ``run_summary`` -- one per assessment, written by the runner. The whole-run totals, including the
  AWS call and throttle counts that ``elapsed_seconds`` on its own cannot explain.

One file rather than two because the pair is only useful joined: a summary says a run took four
minutes and the metrics say which calls it spent them on, and a reader who has to correlate two
files by timestamp will not. ``session_id`` is on both, so one session's records select cleanly,
and so is ``run_id``, which separates one assessment from the next within a long-lived session.

Kept in the tools layer, not helpers, for the same reason ``_activity_sink`` is: it depends on the
``.sra`` directory layout that the strands-free helpers layer must not import.
"""

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from sra_agent_core.helpers import (
    ToolMetric,
    append_jsonl_line,
    get_correlation_id,
    resolve_working_dir,
    set_metric_sink,
)
from sra_agent_core.helpers.observability import current_run_id
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools._context_io import _METRICS_FILE, get_sra_dir

logger = logging.getLogger(__name__)

# Record type discriminators. Spelled as constants because the analysis side selects on them and a
# typo would silently return no rows rather than fail.
RECORD_TOOL_METRIC = "tool_metric"
RECORD_RUN_SUMMARY = "run_summary"

# One per plan-guidance retrieval, and the only record in this file that carries billable units.
#
# It exists because the obvious place to look for one does not have it. ``run_summary`` carries
# ``calls_by_service``, which is where the README sent a reader for the cost of a session -- but the
# assessment emits that record and the assessment is forbidden from reading the knowledge base
# (``test_the_assessment_calls_nothing_that_reads_the_knowledge_base``). So the field the docs named
# as the billable unit was structurally always absent, while every billable call happened one layer
# away in the plan path, counted by nothing. The only production trace was the activity log's
# knowledge_retrieval events, which is a grep rather than a metric.
RECORD_GUIDANCE_SUMMARY = "guidance_summary"


def _write_metric(metric: ToolMetric, target: Path) -> None:
    """Append one tool-latency record, never raising into the tool call that produced it.

    Args:
        metric: The measured call.
        target: The metrics file.
    """
    record = {
        "record_type": RECORD_TOOL_METRIC,
        # Fixed microsecond precision, matching the activity log, so the two can be interleaved by
        # timestamp when a slow call has to be tied to what the agent was doing at the time.
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "session_id": metric.get("correlation_id") or "",
        "tool_name": metric.get("tool_name"),
        "status": metric.get("status"),
        "error_type": metric.get("error_type"),
        "region": metric.get("region"),
        "latency_ms": metric.get("latency_ms"),
        # Null for a call the caller made itself, and the invoking operation's name for one made on
        # its behalf. The distinction the file could not previously express: an assessment's own
        # lookups emit metrics by design, so "how many tools did the agent decide to call" is
        # ``select(.invoked_by == null)`` rather than a guess from the tool names.
        "invoked_by": metric.get("invoked_by"),
        "run_id": metric.get("run_id"),
    }
    write_error = append_jsonl_line(target, record)
    if write_error:
        # Warned, not raised: a lost latency sample is a gap in a diagnostic, and failing the tool
        # call that produced it would trade a measurement for the thing being measured.
        logger.warning("metric sink could not append: %s", for_log(write_error))


def install_metric_sink(working_directory: str = "") -> None:
    """Install the metric sink so every tool call's latency is appended to .sra/metrics.jsonl.

    Resolves the path once and registers a sink that writes to it, mirroring
    ``install_activity_sink``: the path is fixed at install time because the sink is installed
    before any call and the assessment seam carries no working directory of its own. A bad
    directory leaves the sink uninstalled with a warning rather than raising at startup, so a
    misconfigured path costs metrics and not the session.

    Args:
        working_directory: Base directory containing (or that will contain) the .sra folder.
            Defaults to default_working_dir().
    """
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        logger.warning("metric sink not installed: %s", for_log(error.get("message")))
        return
    target = get_sra_dir(effective_dir) / _METRICS_FILE
    set_metric_sink(lambda metric: _write_metric(metric, target))


def _append_summary(
    record_type: str, working_directory: str, summary: Mapping[str, Any]
) -> Optional[str]:
    """Append one summary record of the given type to .sra/metrics.jsonl.

    Shared by the two summary writers rather than copied, because what they have in common is
    everything except the discriminator: both are produced once at a known point by a caller that
    owns the contents, and neither has a sink seam to hang off.

    Args:
        record_type: The discriminator to write under.
        working_directory: Base directory holding the .sra folder. Already resolved by the caller
            in the normal flow; re-resolved here so a caller passing "" still writes somewhere
            sensible.
        summary: The totals. Written under ``record_type`` and a timestamp; the caller owns what
            goes in it.

    Returns:
        None on success, or the write error, so a caller can report a failed write rather than
        having it vanish into a log.
    """
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        return str(error.get("message", "could not resolve the working directory"))
    record = {
        "record_type": record_type,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "session_id": get_correlation_id() or "",
        "run_id": current_run_id(),
        **dict(summary),
    }
    return append_jsonl_line(get_sra_dir(effective_dir) / _METRICS_FILE, record)


def append_run_summary(working_directory: str, summary: Mapping[str, Any]) -> Optional[str]:
    """Append one whole-run assessment summary to .sra/metrics.jsonl.

    Args:
        working_directory: Base directory holding the .sra folder.
        summary: The run's totals.

    Returns:
        None on success, or the write error, so the runner can report a failed write among the
        run's errors rather than having it vanish into a log.
    """
    return _append_summary(RECORD_RUN_SUMMARY, working_directory, summary)


def append_guidance_summary(working_directory: str, summary: Mapping[str, Any]) -> Optional[str]:
    """Append one plan-guidance retrieval summary to .sra/metrics.jsonl.

    The record that carries what a plan cost. See ``RECORD_GUIDANCE_SUMMARY`` for why the
    assessment's own summary could never do it.

    Args:
        working_directory: Base directory holding the .sra folder.
        summary: The retrieval's totals, including ``calls_by_service`` whose
            ``bedrock-agent-runtime`` and ``bedrock-runtime`` entries are the session's only
            billable units: the retrievals and the guardrail screens of their passages.

    Returns:
        None on success, or the write error. The caller warns rather than failing the retrieval:
        guidance already retrieved is worth more than the record of what it cost.
    """
    return _append_summary(RECORD_GUIDANCE_SUMMARY, working_directory, summary)
