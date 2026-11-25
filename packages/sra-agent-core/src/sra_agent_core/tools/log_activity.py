# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The log_activity @tool function.

Appends one structured lifecycle event to the ``.sra/activity-log.jsonl`` audit trail. This is
the agent-callable front door to the same log ``export_user_stories`` already writes to, for the
lifecycle events automatic tool-call logging cannot record: an assessment starting, a plan
completing, a request declined as out of scope. The record schema and the ``event_type`` enum are
defined in ``_activity_log``, and the redaction policy in ``_redaction``; the file format and
append semantics are shared with every other writer through ``helpers.local_io``.

Writes go through ``append_jsonl_line``, whose one-line-per-call append holds under the concurrent
tool dispatch this package runs under: the log is append-only (no read-modify-write, so it needs no
lock, unlike the .sra state files) and each record is a single small O_APPEND write that does not
interleave with a concurrent one — see the atomicity discussion in ``append_jsonl_line``.

Redaction is applied here, before the record is handed to the writer, so a recognized sensitive
value in ``tool_inputs`` never reaches disk, and a credential in ``summary``,
``tool_result_summary`` or ``error`` is scrubbed with the same patterns the activity sink applies
to tool results and errors. The policy lives in ``_redaction`` and is shared with the automatic
activity sink so a recognizable value is redacted regardless of which path records the event.
Recognition is best-effort by key name and value shape — a secret with no distinctive key or
shape (a raw value under a generic key) cannot be detected by any such scheme, so callers must
not pass raw secrets expecting redaction to catch it.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    ToolResponse,
    append_jsonl_line,
    require_non_empty,
    require_strings,
    resolve_working_dir,
    success_response,
    unexpected_error,
    validation_error,
)
from sra_agent_core.helpers.observability import (
    get_correlation_id,
    observe_tool,
    set_correlation_id,
)
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools._activity_log import (
    _EVENT_TYPES,
    _OPTIONAL_FIELDS,
    build_activity_record,
)
from sra_agent_core.tools._context_io import _ACTIVITY_LOG_FILE, _SRA_DIR, get_sra_dir
from sra_agent_core.tools._redaction import redact_summary, redact_tool_inputs

logger = logging.getLogger(__name__)

# The event enum (_EVENT_TYPES) and the record's optional field set (_OPTIONAL_FIELDS) are
# owned by _activity_log so this tool, export_user_stories, and the activity sink all agree on one
# schema; the record itself is assembled via build_activity_record for the same reason. Redaction
# runs here, under the shared _redaction policy, before the record reaches the builder, which does
# none of its own.

# timestamp and session_id are MANAGED, not accepted from the caller: an audit record must not
# let its writer stamp its own time or invent its own session id (session_id is generated
# at session start). The tool stamps timestamp and resolves session_id from the
# correlation id, rejecting either if the caller tries to set it — mirroring how save_sra_context
# rejects the created_at/updated_at/schema_version it manages.
_MANAGED_FIELDS: FrozenSet[str] = frozenset({"timestamp", "session_id"})

# Every key the event dict may contain: the two required caller-authored fields plus the
# optionals. Managed fields are deliberately excluded — supplying one is a validation error.
_ALLOWED_EVENT_KEYS: FrozenSet[str] = frozenset({"event_type", "summary", *_OPTIONAL_FIELDS})

# Optional fields that must be strings when present: every optional except tool_inputs, which is
# a dict. Derived from _OPTIONAL_FIELDS so adding an optional string field is a single edit
# there rather than one here too. An agent supplies these from generated JSON, where the
# declared type is not enforced, so a wrong-typed value would otherwise persist off-schema.
_OPTIONAL_STRING_FIELDS: Tuple[str, ...] = tuple(f for f in _OPTIONAL_FIELDS if f != "tool_inputs")


def _validate_event(event: Dict[str, Any]) -> Optional[str]:
    """Validate the caller-supplied event dict against the activity-log record schema.

    Checks, in order:
    - event is a non-empty dict
    - it does not set a managed field (timestamp/session_id are tool-owned)
    - it has no unknown keys
    - event_type is present and a member of the event type enum
    - summary is a present, non-blank string
    - each optional string field, when present, is a string; tool_inputs, when present, is a dict

    Mirrors save_sra_context._validate_updates: the tool takes an open event object and the
    schema is enforced here rather than by the signature, so the agent gets one clear message
    naming the offending field rather than a raw TypeError.

    Args:
        event: The caller-provided event object.

    Returns:
        An error message string if validation fails, or None if the event is valid. Returns a
        bare message (not a ToolResponse) to match save_sra_context._validate_updates, the peer
        agent-dict schema validator; the single caller wraps it in validation_error(). The
        require_non_empty/require_strings results are unwrapped to their message for the same
        reason.
    """
    if not isinstance(event, dict):
        return f"event must be a JSON object (dict), got {type(event).__name__}."
    if not event:
        return "event must not be empty."

    managed = _MANAGED_FIELDS & event.keys()
    if managed:
        return (
            f"{sorted(managed)} is managed automatically and cannot be set on the event. "
            f"Remove it; the tool stamps timestamp and resolves session_id itself."
        )

    unknown = event.keys() - _ALLOWED_EVENT_KEYS
    if unknown:
        return (
            f"Unknown event key(s): {quote_untrusted(repr(sorted(unknown)))}. "
            f"Allowed keys: {sorted(_ALLOWED_EVENT_KEYS)}"
        )

    # isinstance guard before the membership test: an unhashable event_type (a list or dict from
    # model-generated JSON) would raise TypeError on `in _EVENT_TYPES`, and observe_call re-raises
    # unchanged, so it would escape the tool as a raw exception instead of the error envelope.
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in _EVENT_TYPES:
        return (
            f"event_type must be one of {sorted(_EVENT_TYPES)}, got "
            f"{quote_untrusted(repr(event_type))}."
        )

    # summary is required and human-authored; a blank or non-str would be an unreadable log line.
    summary_error = require_non_empty(summary=event.get("summary"))
    if summary_error:
        return summary_error["message"]

    # Optional string fields, when set, must be strings — an agent's generated JSON is not bound
    # by the schema's declared types. require_strings allows blank, which is meaningful here
    # (e.g. an empty error message). A field that is absent or explicitly null is "not set" and
    # is skipped, so both omitting it and passing null stay valid (they serialize to the same
    # null in the record).
    present_strings = {f: event[f] for f in _OPTIONAL_STRING_FIELDS if event.get(f) is not None}
    string_error = require_strings(**present_strings)
    if string_error:
        return string_error["message"]

    # tool_inputs is an object or null. A non-dict cannot be redacted key-by-key.
    tool_inputs = event.get("tool_inputs")
    if tool_inputs is not None and not isinstance(tool_inputs, dict):
        return (
            f"tool_inputs must be a JSON object (dict) or null, got {type(tool_inputs).__name__}."
        )

    return None


@tool
@observe_tool
def log_activity(event: Dict[str, Any], working_directory: str = "") -> ToolResponse:
    """Append one lifecycle event to the .sra/activity-log.jsonl audit trail.

    Records a significant action the agent took so the customer can later review what the
    agent did, when, and why. Use this for lifecycle events the automatic tool-call
    logging does not capture on its own: an assessment starting or completing, a plan being
    generated, custom context being ingested, a context reset, or a request declined as out of
    scope. Each call appends exactly one JSON line; the log is never overwritten or truncated.

    When to call it. These events are not captured by the automatic tool-call logging, so log
    each one yourself: session_start at the beginning of every session, assessment_start and
    assessment_complete around an assessment, plan_start and plan_complete around plan
    generation, and out_of_scope when you decline a request.

    The event's timestamp and session_id are set automatically — do not include them. timestamp
    is stamped at write time and session_id is the current agent session id.

    Recognizable sensitive values in event["tool_inputs"] (credentials, access keys, auth
    tokens, private keys), and secret shapes and values written after a credential name in
    summary, tool_result_summary and error, are redacted to "[REDACTED]" before anything is
    written. Detection is best-effort by key name and value shape, not exhaustive — do not pass a
    raw secret expecting redaction to catch it, since a secret under a generic key with no
    distinctive shape cannot be recognized.

    Args:
        event: The event to log, a JSON object with these keys:
            - event_type (required): the category of event. Must be one of: session_start,
              tool_call, tool_error, context_write, assessment_start, assessment_complete,
              plan_start, plan_complete, export, ingestion_start, ingestion_complete,
              context_reset, uninstall, out_of_scope.
            - summary (required): a human-readable one-line description of what happened (e.g.
              "Assessment complete. 23 findings: 7 HIGH, 11 MEDIUM, 5 LOW.").
            - tool_name (optional): name of the tool this event concerns.
            - tool_inputs (optional): inputs passed to the tool; sensitive values are redacted.
            - tool_result_summary (optional): a short summary of a tool result (e.g. "Found 23
              findings across 8 accounts"). Full result payloads are never logged.
            - workflow (optional): the workflow the event occurred within (e.g. assessment,
              plan_generation, export).
            - account_id (optional): the AWS account ID in scope at the time of the event.
            - error (optional): an error message when the event represents a failure.
        working_directory: Base directory containing (or that will contain) the .sra folder.
            Defaults to the session's working directory if not specified.

    Returns:
        On success: {"status": "success", "data": {"event_type": str, "session_id": str,
            "timestamp": str, "working_directory": str, "activity_log":
            ".sra/activity-log.jsonl"}}
        On failure: {"status": "error", "error_type": "validation"|"unexpected",
            "message": "..."}
    """
    validation_message = _validate_event(event)
    if validation_message:
        return validation_error(validation_message)

    # Guard working_directory's type before resolve_working_dir, which calls .strip() on its
    # first line: a non-str from model-generated JSON would raise AttributeError out of the tool
    # rather than returning the error envelope. export_findings guards this the same way.
    wd_error = require_strings(working_directory=working_directory)
    if wd_error:
        return wd_error

    # Resolve the working directory (allowlist/denylist, symlink-safe) before touching disk.
    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error:
        return dir_error

    event_type = event["event_type"]

    # session_id is required. It is the session correlation id so every event in a
    # session groups together; if no session has been started (a standalone call), generate and
    # set one now so the field is never null and subsequent events in this context correlate.
    session_id = get_correlation_id() or set_correlation_id()

    # Redact before building the record: the raw tool_inputs never reaches the shared builder or
    # append_jsonl_line. The policy lives in _redaction and is shared with the activity sink, so a
    # recognizable value is redacted regardless of which path records the event.
    redacted_inputs = redact_tool_inputs(event.get("tool_inputs"))
    # The free-text fields: secret shapes and values after a credential name, as the activity sink.
    summary = redact_summary(event["summary"]) or ""

    # Assemble the canonical ten-key record via the shared builder so this tool,
    # export_user_stories, and the activity sink all emit the identical schema and timestamp
    # format. The builder stamps the microsecond-precision timestamp; the redacted tool_inputs
    # and the caller's optionals are passed through.
    record = build_activity_record(
        event_type=event_type,
        summary=summary,
        session_id=session_id,
        timestamp=datetime.now(timezone.utc),
        tool_name=event.get("tool_name"),
        tool_inputs=redacted_inputs,
        tool_result_summary=redact_summary(event.get("tool_result_summary")),
        workflow=event.get("workflow"),
        account_id=event.get("account_id"),
        error=redact_summary(event.get("error")),
    )

    # Unlike export_user_stories, where a failed append is a non-fatal warning on top of a file
    # the customer already has, here the append IS the deliverable: if it fails the event was
    # not recorded, so surface it as an error the agent can act on.
    log_error = append_jsonl_line(get_sra_dir(effective_dir) / _ACTIVITY_LOG_FILE, record)
    if log_error:
        return unexpected_error(f"Cannot append to {_ACTIVITY_LOG_FILE}: {log_error}")

    logger.info("Logged %s event to %s", event_type, _ACTIVITY_LOG_FILE)

    return success_response(
        {
            "event_type": event_type,
            "session_id": session_id,
            # Echo the record's own timestamp so the response matches the logged line exactly
            # (the shared builder owns the format).
            "timestamp": record["timestamp"],
            # activity_log is relative to working_directory; return both so a caller that passed a
            # non-default working_directory can resolve the absolute path (export_user_stories
            # returns both for the same reason).
            "working_directory": effective_dir,
            "activity_log": f"{_SRA_DIR}/{_ACTIVITY_LOG_FILE}",
        }
    )
