# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared definition of the .sra/activity-log.jsonl record and its event types.

Three writers append to the activity log — the log_activity tool (explicit lifecycle events),
export_user_stories (its own export event), and the activity sink (one record per tool call).
Without a shared definition each re-derives the field set and the timestamp format, and they
drift: before this module existed, the export writer emitted nine keys with no session_id and a
variable-precision timestamp, so a consumer relying on the canonical ten-key schema broke on any
line an export wrote.

This module owns the two things every writer must agree on: the ``_EVENT_TYPES`` enum (the
log's fixed vocabulary) and ``build_activity_record`` (the canonical ten-key record
with a fixed-precision timestamp). Redaction is deliberately NOT here — each writer redacts the
values it controls before calling in, under the shared policy in ``_redaction``. Callers own
resolving the session id and supplying the instant, so this stays a pure builder with no I/O and
no clock.
"""

from datetime import datetime
from typing import Any, Dict, FrozenSet, Optional, Tuple

# The event type enum. The log's fixed vocabulary; an event_type outside this set is a typo or
# an unmodeled category, so keeping it queryable means writers validate against this set. Kept as
# a frozenset so membership is O(1) and the value cannot be mutated at runtime. Adding a category
# means adding it here, where every writer reads it.
_EVENT_TYPES: FrozenSet[str] = frozenset(
    {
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
)

# The record's optional fields, in schema order. Present in every record as explicit null when the
# writer omits them, so each line is a complete object with a stable key set rather than a sparse
# one that varies per event — a consumer can rely on all ten keys being present.
_OPTIONAL_FIELDS: Tuple[str, ...] = (
    "tool_name",
    "tool_inputs",
    "tool_result_summary",
    "workflow",
    "account_id",
    "error",
)


def build_activity_record(
    event_type: str,
    summary: str,
    session_id: str,
    timestamp: datetime,
    *,
    tool_name: Optional[str] = None,
    tool_inputs: Optional[Dict[str, Any]] = None,
    tool_result_summary: Optional[str] = None,
    workflow: Optional[str] = None,
    account_id: Optional[str] = None,
    error: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the canonical ten-key activity-log record shared by every writer.

    Returns exactly the ten schema keys in schema order, with the four required fields first and
    the six optionals as explicit null when omitted, so every line is a complete object a
    consumer can read by a stable key set. The timestamp is formatted at microsecond precision so
    the format is identical across writers and the fraction is not dropped when microsecond is 0
    (isoformat()'s default). Ordering by that timestamp is best-effort: it is the caller's
    wall-clock instant, which can regress under a clock adjustment, so consumers must not treat
    lexical timestamp order as a strict happened-before across events. The authoritative order is
    the append order of the JSONL file itself (line position), which O_APPEND preserves however
    many tool calls append concurrently -- each write lands at EOF (see append_jsonl_line).

    Callers that carry writer-specific fields (e.g. export's story_count) may add them to the
    returned dict; the ten canonical keys are always present regardless. This builder does no I/O,
    reads no clock, and applies no redaction — the caller resolves the session id, supplies the
    instant, and redacts any sensitive values in tool_inputs before calling in.

    Args:
        event_type: The event category. Callers that accept an untrusted value validate it
            against _EVENT_TYPES first; this builder does not re-check.
        summary: Human-readable one-line description of what happened.
        session_id: The session correlation id (resolved by the caller).
        timestamp: The event instant (timezone-aware UTC); formatted to microsecond precision.
        tool_name: Name of the Strands tool this event concerns, if applicable.
        tool_inputs: Inputs passed to the tool, already redacted by the caller, if applicable.
        tool_result_summary: A short summary of a tool result (never the full payload).
        workflow: The workflow the event occurred within (e.g. assessment, export).
        account_id: The AWS account ID in scope at the time of the event, if applicable.
        error: An error message when the event represents a failure; null on success.

    Returns:
        A dict with the ten record keys in schema order.
    """
    return {
        "timestamp": timestamp.isoformat(timespec="microseconds"),
        "event_type": event_type,
        "session_id": session_id,
        "summary": summary,
        "tool_name": tool_name,
        "tool_inputs": tool_inputs,
        "tool_result_summary": tool_result_summary,
        "workflow": workflow,
        "account_id": account_id,
        "error": error,
    }
