# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Activity-log sink: turns each tool call into an activity-log audit record.

The tool-call seams (observe_call for MCP, assess._evidence.gather for the deterministic
assessment) emit a ToolActivity per call; this module is the sink that consumes it, so both paths
produce one identical schema of record. install_activity_sink wires it in at startup. Kept in the
tools layer, not helpers, because it depends on the record builder and the redaction policy the
strands-free helpers layer must not import.

Redaction runs here, before the record is built, so a recognizable secret in the inputs never
reaches disk; tool_result_summary is a short human summary, never the full response payload.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

from sra_agent_core.helpers import (
    ToolActivity,
    append_jsonl_line,
    is_safe_call_error,
    resolve_working_dir,
    sanitized_message,
    set_activity_sink,
)
from sra_agent_core.helpers.aws_ids import is_account_id
from sra_agent_core.helpers.untrusted import for_log, unquote
from sra_agent_core.tools._activity_log import build_activity_record
from sra_agent_core.tools._context_io import _ACTIVITY_LOG_FILE, get_sra_dir
from sra_agent_core.tools._redaction import normalize_key, redact_summary, redact_tool_inputs

logger = logging.getLogger(__name__)

# Cap on a tool_result_summary; it is a hint, not the payload.
_SUMMARY_CAP = 300

# Window a summary/error is sliced to before the credential-shape scrub runs. A tool message can be
# megabytes; running the regexes over all of it would be wasteful, and everything past _SUMMARY_CAP
# is discarded anyway, so a shape straddling this (far larger) cut can never reach disk.
_SCRUB_WINDOW = 4096

# Cap on the serialized tool_inputs, and the place the bound append_jsonl_line depends on is
# enforced: it needs each line to go out in one write(2), and this is what keeps a line small enough
# that it does. Not a filesystem block -- a write spanning several lands whole on the local
# filesystems in scope, and this cap alone already exceeds one -- but a bound has to exist
# somewhere, because a line that had to be written twice could interleave with a concurrent appender
# and there is no rotation to clean up after it. A gap-analysis or save_user_stories call can carry
# multi-KB inputs, so inputs larger than this are replaced with a truncation marker.
_INPUTS_CAP = 4096

# Tools that write their own CANONICAL ten-key record via build_activity_record on success: the
# sink skips only their success tool_call, which would otherwise duplicate that canonical record.
# The list is exactly these three. Other tools that append to the log (retrieve_knowledge,
# save_user_stories) write a non-canonical supplementary line (raw dict, no session_id/tool_inputs,
# an event_type outside _EVENT_TYPES), so they are NOT listed -- the sink's canonical tool_call is
# the only conformant record of those calls, and skipping it would leave the call with no ten-key
# record at all. Only the success path is skipped: these three write conditionally (log_activity and
# export_user_stories on success once .sra exists; reset_sra_state on every success -- an actual
# reset and the "nothing to reset" no-op alike), so a non-success (a failed call, or a reset
# dry-run refusal) is still recorded here as a tool_error rather than vanishing.
# test_self_logging_set_matches_the_real_tool_names locks these to the real tools.
_SELF_LOGGING_TOOLS = frozenset({"log_activity", "export_user_stories", "reset_sra_state"})


def _account_id_of(inputs: Any) -> Optional[str]:
    """Best-effort AWS account id from a tool's inputs, or None, for the record's account_id.

    Matches only a key normalizing to ``accountid`` (via normalize_key, so AccountId/account_id
    resolve) whose value has the shape of an AWS account id (is_account_id). Requiring the shape
    both keeps the field trustworthy (a name/alias mistakenly passed under such a key is not lifted)
    and bounds it to 12 digits, so a large string can't defeat the record's line-size bound the way
    every other tool-controlled field is bounded. A bare ``account`` key is excluded too. Top-level
    keys only: a nested account_id is intentionally not extracted — SRA tools pass it at the top
    level, so the record's account_id is null for the rare nested case rather than descending
    arbitrary structures.
    """
    if not isinstance(inputs, dict):
        return None
    for key, value in inputs.items():
        if (
            isinstance(key, str)
            and normalize_key(key) == "accountid"
            and isinstance(value, str)
            and is_account_id(value)
        ):
            return value
    return None


def _scrub_and_cap(text: Optional[str]) -> Optional[str]:
    """Scrub credential shapes from a summary/error, then truncate to the cap.

    Slices to _SCRUB_WINDOW before scrubbing (the regexes should not run over a multi-MB message),
    scrubs, then caps to _SUMMARY_CAP. Scrub-before-cap so a shape can't straddle the 300-char cut
    and survive; the window cut is far past the cap, so a shape straddling it is discarded anyway.
    """
    if text is None:
        return None
    # The quote sentinels mark outside text for the labeller on the way to the model. The log is
    # not read through the labeller, so they are removed rather than written as control bytes.
    scrubbed = redact_summary(unquote(text[:_SCRUB_WINDOW]))
    return scrubbed[:_SUMMARY_CAP] if scrubbed is not None else None


def _cap_inputs(inputs: Optional[dict]) -> Optional[dict]:
    """Bound the serialized size of the (already-redacted) tool_inputs, keeping it a dict or null.

    A tool can carry multi-KB inputs; an unbounded line would break append_jsonl_line's single-write
    atomicity (scoped to small records) and grow an unrotated file. If the serialized form exceeds
    _INPUTS_CAP -- or cannot be serialized at all, e.g. a nested non-string key that json.dumps
    rejects -- it is replaced with a truncation marker, so the written record is always bounded and
    JSON-serializable rather than dropped by the writer.
    """
    if inputs is None:
        return None
    try:
        # Measure the way append_jsonl_line writes it (json.dumps default, ensure_ascii=True) so the
        # cap is a real bound on the on-disk line even for non-ASCII inputs.
        size = len(json.dumps(inputs))
    except (TypeError, ValueError):
        return {"_truncated": "tool_inputs omitted: not JSON-serializable"}
    if size > _INPUTS_CAP:
        return {"_truncated": f"tool_inputs omitted: {size} bytes exceeded {_INPUTS_CAP}"}
    return inputs


def _summarize_result(response: Any) -> Optional[str]:
    """A short human-readable summary of a ToolResponse, or None. Never the full payload.

    Returns the summary uncapped; _write caps it after redaction (see _cap).
    """
    if not isinstance(response, dict):
        return None
    if response.get("status") == "success":
        data = response.get("data")
        if isinstance(data, dict):
            message = data.get("message")
            if isinstance(message, str) and message:
                return message
            keys = ", ".join(k for k in list(data)[:5] if isinstance(k, str))
            return f"success ({keys})" if keys else "success"
        if isinstance(data, list):
            return f"success ({len(data)} items)"
        return "success"
    error_type = response.get("error_type")
    # A safe_call error's message carries AWS's own text, which only the server's log keeps.
    message = (
        sanitized_message(response) if is_safe_call_error(response) else response.get("message")
    )
    detail = ": ".join(part for part in (error_type, message) if isinstance(part, str) and part)
    return detail or "error"


class _Classified(NamedTuple):
    """The outcome-dependent parts of one tool call's record. Named so a transposition of the two
    Optional[str] fields (tool_result_summary vs error) can't happen silently."""

    event_type: str
    summary: str
    tool_result_summary: Optional[str]
    error: Optional[str]


def _classify(tool_name: str, response: Any, exception: Optional[str]) -> _Classified:
    """Derive the event_type, summary, tool_result_summary, and error for one tool call.

    A raised exception, a non-ToolResponse return, or any response that is not a success is a
    tool_error with error set; only a success ToolResponse is a tool_call.
    """
    if exception:
        return _Classified("tool_error", f"Tool {tool_name} raised an exception", None, exception)
    if not isinstance(response, dict):
        # No exception, but no ToolResponse dict either (emit_tool_activity passes response=None
        # for a non-dict return). Every seam treats that contract violation as a non-success -- the
        # metric records 'unknown', the assessment a failed lookup -- so the audit records a
        # tool_error here rather than a misleading successful tool_call, and both seams agree.
        return _Classified(
            "tool_error",
            f"Tool {tool_name} returned no ToolResponse",
            None,
            "tool returned no ToolResponse",
        )
    result_summary = _summarize_result(response)
    # Anything that is not an explicit success is a tool_error: status "error", but also an unknown
    # or missing status (_summarize_result already returns the error-style detail for those, so a
    # tool_call here would carry an error string as its summary with a null error field). Matches
    # the metric path, which records any non-success as a non-success. response is a dict here.
    if response.get("status") != "success":
        return _Classified(
            "tool_error", f"Tool {tool_name} returned an error", result_summary, result_summary
        )
    return _Classified("tool_call", f"Tool {tool_name} completed", result_summary, None)


def _write(activity: ToolActivity, target: Path) -> None:
    """Build the activity record for one ToolActivity and append it.

    Called only through emit_tool_activity, whose guard catches anything this raises -- so a bug
    here never breaks the tool call and is logged (at error) there. This function therefore needs
    no blind-except of its own. An append failure is reported by append_jsonl_line's return value,
    not a raise, so it is logged here as a warning (a transient/disk issue, not a code bug).
    """
    tool_name = activity.get("tool_name") or "unknown"
    inputs = activity.get("tool_inputs")
    event_type, summary, result_summary, error = _classify(
        tool_name, activity.get("response"), activity.get("exception")
    )
    if tool_name in _SELF_LOGGING_TOOLS and event_type == "tool_call":
        # log_activity / export_user_stories write their own canonical record on the success
        # path, so skip the sink's duplicate tool_call. A tool_error is still recorded, because
        # they write conditionally (on success, once .sra exists); skipping a failed call too
        # would drop it from the audit trail entirely.
        return
    record = build_activity_record(
        event_type=event_type,
        summary=summary,
        session_id=activity.get("correlation_id") or "",
        timestamp=datetime.now(timezone.utc),
        tool_name=tool_name,
        tool_inputs=_cap_inputs(redact_tool_inputs(inputs if isinstance(inputs, dict) else None)),
        # A result summary/error is the tool's own message text: scrub credential shapes, then
        # cap. Scrub-before-cap so a shape can't straddle the cut and survive the scrub.
        tool_result_summary=_scrub_and_cap(result_summary),
        workflow=activity.get("workflow"),
        account_id=_account_id_of(inputs),
        error=_scrub_and_cap(error),
    )
    write_error = append_jsonl_line(target, record)
    if write_error:
        logger.warning("activity sink could not append: %s", for_log(write_error))


def install_activity_sink(
    working_directory: str = "",
) -> Optional[Callable[[ToolActivity], None]]:
    """Install the activity sink so every tool call is appended to .sra/activity-log.jsonl.

    Resolves the log path once and registers a sink that writes to it, replacing any sink
    already installed. A bad working directory leaves the current sink in place (a warning)
    rather than raising at startup.

    This is the session-wide audit trail: the path is fixed at install time, so it does not
    follow a per-call ``working_directory`` an individual tool may be given, and the assessment
    seam carries none. Explicit writers like log_activity place their own output where told.
    Tools without a ``working_directory`` default to default_working_dir(), the same directory
    this resolves an empty argument to.

    Args:
        working_directory: Base directory containing (or that will contain) the .sra folder.
            Defaults to default_working_dir().

    Returns:
        The installed sink, or None when the directory was rejected.
    """
    sink = build_activity_sink(working_directory)
    if sink is not None:
        set_activity_sink(sink)
    return sink


def build_activity_sink(
    working_directory: str = "",
) -> Optional[Callable[[ToolActivity], None]]:
    """Return a sink that appends to .sra/activity-log.jsonl, without installing it.

    Args:
        working_directory: Base directory containing (or that will contain) the .sra folder.
            Defaults to default_working_dir().

    Returns:
        The sink, or None when the directory was rejected (logged as a warning).
    """
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        logger.warning("activity sink not built: %s", for_log(error.get("message")))
        return None
    target = get_sra_dir(effective_dir) / _ACTIVITY_LOG_FILE

    def sink(activity: ToolActivity) -> None:
        _write(activity, target)

    return sink
