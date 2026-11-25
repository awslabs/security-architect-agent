# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The export_user_stories @tool function.

Reads the current implementation plan from ``.sra/user-stories.json`` and writes a single
timestamped point-in-time JSON or CSV file to the project directory for the customer. The tool is
read-only with respect to the plan file: it never rewrites ``user-stories.json`` (that would violate
the system prompt's State Protection rule and make ``updated_at`` misleading). The only ``.sra/``
mutation it makes is an append to the audit trail ``.sra/activity-log.jsonl``.

There is nothing to export when no plan has been saved, and this used to write a file anyway --
headers and no rows, reported as a success. That was defensible while nothing could write the plan
file: an empty export was the closest thing to a plan the product had. Now that
``tools.plan.save_user_stories`` exists, an empty export is a symptom with a remedy, so it is
refused and the refusal says what to do. The customer opening a file that says their plan is empty
learns nothing; the agent being told the plan was never saved can go and save it.
"""

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from strands import tool

from sra_agent_core.helpers import (
    ToolResponse,
    append_jsonl_line,
    export_directory_refusal,
    load_json_safe,
    observe_tool,
    require_confirmation,
    resolve_working_dir,
    success_response,
    unexpected_error,
    validation_error,
    write_new_export,
)
from sra_agent_core.helpers.observability import get_correlation_id, set_correlation_id
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._activity_log import build_activity_record
from sra_agent_core.tools._context_io import (
    _ACTIVITY_LOG_FILE,
    _SRA_DIR,
    _USER_STORIES_FILE,
    get_sra_dir,
)
from sra_agent_core.tools.export._user_story_models import ExportMetadata, StoryExport
from sra_agent_core.tools.export._user_story_serializers import (
    group_by_epic,
    render_csv,
    render_json,
)
from sra_agent_core.tools.plan._schema import PLAN_SCHEMA_VERSION, STORIES_KEY

logger = logging.getLogger(__name__)

_VALID_FORMATS = ("json", "csv")
_FILENAME_PREFIX = "sra-user-stories"


def _is_within_working_dir(working_dir: str, target: Path) -> bool:
    """Return True if ``target`` (symlink-resolved) stays inside the resolved working dir.

    ``working_dir`` has already passed resolve_working_dir's allowlist/denylist. This is the
    final-file re-check: a symlink pre-planted at the predictable export filename resolves to a
    path no longer under ``working_dir`` and is refused, so the write cannot escape the project.
    """
    root = Path(working_dir).resolve()
    resolved = target.resolve()
    return resolved == root or root in resolved.parents


@tool
@observe_tool
def export_user_stories(
    export_format: str = "json",
    working_directory: str = "",
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Export the current implementation plan's epics and user stories.

    Reads the plan from .sra/user-stories.json and writes one timestamped point-in-time file to
    the project directory for the customer (JSON preserves the epic-grouped structure; CSV is one
    row per story with array fields joined by ';', for import into PM tools). The plan file is
    never rewritten; the only .sra/ mutation is an append to the activity log.

    Requires a saved plan. If no stories are on record this writes nothing and says so: save the
    plan first, then export it.

    Always writes a new file; an existing export is never replaced, so a name already taken gets
    a -N suffix. Report the file_path the response returns rather than the name presented for
    approval, which may not be the one written.

    Args:
        export_format: Point-in-time file format, 'json' or 'csv'. Defaults to 'json'.
        working_directory: Project directory containing the .sra folder. Defaults to the
            session's working directory. A directory inside an agent configuration folder such as
            .kiro or .claude is refused.
        customer_confirmed: Whether the customer has approved this export. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, this writes nothing and returns the story count and
            destination for you to present.

    Returns:
        On success, data contains: exported (bool), file_path (relative to working_directory),
        working_directory (so the caller can resolve the file without the response leaking absolute
        paths), format, story_count, epic_count, skipped_count (malformed non-object entries
        dropped), message, and — only if the audit-log append failed — a non-fatal warnings list.
        On an empty plan, an unsupported schema version, an unreadable (corrupt) plan, or a path
        outside the project, a validation error; on a failed export-file write, an unexpected error.
        Called without customer_confirmed=True, a confirmation_required error saying what would be
        written.
    """
    fmt = (export_format or "").strip().lower()
    if fmt not in _VALID_FORMATS:
        return validation_error(
            f"format must be one of {_VALID_FORMATS}, got {quote_untrusted(str(export_format))}"
        )

    working_dir, error = resolve_working_dir(working_directory)
    if error is not None:
        return error
    directory_refusal = export_directory_refusal(working_dir)
    if directory_refusal is not None:
        return validation_error(directory_refusal)

    sra_dir = get_sra_dir(working_dir)
    source, error = load_json_safe(sra_dir / _USER_STORIES_FILE, _USER_STORIES_FILE)
    if error is not None:
        return error
    source = source or {}

    # Fail clearly on a plan written by an incompatible tool version rather than silently
    # producing malformed output. A version is only checked when present: an absent/empty file
    # carries no schema_version, and that case is caught by the empty-plan check below with a
    # message about the missing plan rather than about a version nobody set.
    version = source.get("schema_version")
    if version is not None and version != PLAN_SCHEMA_VERSION:
        return validation_error(
            f"Unsupported plan schema version {quote_untrusted(str(version))} "
            f"(expected '{PLAN_SCHEMA_VERSION}'). "
            "Update your Security Architect Agent for AWS installation to export this plan."
        )

    # A present user_stories that is not a list (e.g. the whole list replaced by a scalar) is a
    # corrupt plan, not a missing one: silently resetting it to [] would report "no plan yet" while
    # the customer's real plan sat unreadable on disk. Treat that as a validation error, the same
    # category as the schema-version mismatch above, and say the file is the problem.
    raw_stories = source.get(STORIES_KEY, [])
    if not isinstance(raw_stories, list):
        logger.warning(
            "%s has a non-list %r value (%s); treating the plan as corrupt",
            _USER_STORIES_FILE,
            STORIES_KEY,
            type(raw_stories).__name__,
        )
        return validation_error(
            f"{_USER_STORIES_FILE} is corrupt: '{STORIES_KEY}' must be a list, got "
            f"{type(raw_stories).__name__}. The plan file could not be read; regenerate the plan."
        )
    stories = [StoryExport.from_persisted(s) for s in raw_stories if isinstance(s, dict)]
    # Non-dict entries are dropped from the export; surface the count so an under-reported
    # story_count is explainable rather than a silent discrepancy the customer can't account for.
    skipped_count = sum(1 for s in raw_stories if not isinstance(s, dict))
    if skipped_count:
        logger.warning(
            "Skipped %d malformed (non-object) story entries during export", skipped_count
        )

    # Nothing to export is a refusal, not an empty file. Checked before the confirmation gate so
    # the customer is never asked to approve a write with no content in it, and phrased as the one
    # thing that resolves it. Two distinct causes, kept distinct: a plan that was never saved is
    # the agent's next step, whereas a file whose every entry was unreadable is a corrupt plan and
    # saying "save one first" would be wrong -- there is one there.
    if not stories:
        if skipped_count:
            return validation_error(
                f"{_SRA_DIR}/{_USER_STORIES_FILE} holds {skipped_count} entr(ies) and none of them "
                "is a user story object, so there is nothing to export. The plan file is corrupt; "
                "regenerate the plan and save it."
            )
        return validation_error(
            "There is no implementation plan to export: no user stories are on record in "
            f"{_SRA_DIR}/{_USER_STORIES_FILE}. Generate the plan and save it first, then export it."
        )

    # One grouping drives both the count and the JSON output, so epic_count can never disagree
    # with the number of epics actually emitted.
    epic_groups = group_by_epic(stories)
    epic_count = len(epic_groups)

    # One timestamp for the whole logical operation so the export filename, the JSON metadata
    # exported_at, and the activity-log entry all correlate rather than skewing by milliseconds.
    now = datetime.now(timezone.utc)

    metadata = ExportMetadata.build(fmt, len(stories), epic_count, source, now)
    content = render_json(metadata, epic_groups) if fmt == "json" else render_csv(stories)

    # Filename carries microseconds, not just seconds: two exports in the same second (an agent
    # retry, a double-clicked UI button) would otherwise resolve to one name. write_new_export
    # below is what makes a collision safe rather than silent; the microsecond keeps the ordinary
    # case off its -N path, so the names customers see stay one-per-export and sort by time.
    #
    # Kept local rather than moved to helpers.export_io's export_filename, which the findings and
    # diagram exports share: that one stamps to the second, and adopting it here would trade a
    # distinct name for a suffixed one on a retry. The three share the write and its guarantee,
    # not the naming.
    stamp = now.strftime("%Y-%m-%dT%H-%M-%S-") + f"{now.microsecond:06d}"
    requested = Path(working_dir) / f"{_FILENAME_PREFIX}-{stamp}.{fmt}"

    # Re-validate the resolved target stays under the (already-validated) working dir before
    # writing: a symlink pre-planted at the predictable filename must not redirect the write
    # outside the project. Mirrors the input-path guard rather than trusting the constructed path.
    #
    # This is a point-in-time check, and the TOCTOU window it used to leave is now closed by the
    # writer rather than by this guard: write_new_export creates with O_CREAT|O_EXCL, which fails
    # on a path that exists -- a symlink included -- so a link planted between the resolve here
    # and the write is not followed, it is skipped in favour of the next -N name. Back when the
    # write was an atomic rename the window could not be closed at all, because os.rename does
    # not expose O_NOFOLLOW portably.
    #
    # Kept anyway, ahead of the write: it refuses an escaping path outright with a message naming
    # the file, where O_EXCL alone would quietly write somewhere the customer did not ask for.
    if not _is_within_working_dir(working_dir, requested):
        return validation_error(f"Refusing to write: {requested.name} resolves outside the project")

    # Gated after the path guard and immediately before the write, so the refusal names what the
    # customer is being asked to approve -- and so a write that would be refused for escaping the
    # project is never put to them as a choice.
    #
    # The destination is named as a pattern rather than as requested.name: the stamp above is
    # this refused call's, down to the microsecond, so the file the confirmed call writes never
    # carries the name a customer would have approved here -- and write_new_export may add a -N
    # suffix on top of that.
    #
    # The count is inlined rather than branching on ``stories``: an empty plan is refused above,
    # before the gate, so there is no empty case left for this summary to describe.
    refusal = require_confirmation(
        customer_confirmed,
        tool="export_user_stories",
        summary=(
            f"Would write {len(stories)} user story(ies) across {epic_count} epic(s) as "
            f"{fmt.upper()} to a new file in {quote_untrusted(working_dir)}, named "
            f"{_FILENAME_PREFIX}-<timestamp>.{fmt}."
        ),
        payload={"directory": working_dir, "format": fmt},
        state={"stories": raw_stories},
        scope=working_dir,
    )
    if refusal is not None:
        return refusal

    try:
        # write_new_export rather than an atomic replace, matching the findings and diagram
        # exports: a replace loses the earlier export outright, and an export is customer-owned
        # and unprotected, so that loss is unrecoverable and reported as success. The microsecond
        # stamp makes the collision unlikely; this makes it survivable.
        #
        # It raises instead of returning a message. A write failure is an unexpected environment
        # problem (full disk, permissions), not caller input, so it stays classified unexpected
        # rather than validation. ValueError is caught beside OSError for the lone-surrogate case:
        # a truncated emoji in model-authored story text parses as str and reaches a CSV cell
        # verbatim, where it cannot be UTF-8 encoded. The JSON renderer escapes it to ASCII
        # instead, so the format decides whether this branch is reachable at all.
        destination = write_new_export(requested, content)
    except (OSError, ValueError) as e:
        return unexpected_error(f"Cannot write {requested.name}: {quote_untrusted(str(e))}")

    # The customer-facing response reports the path RELATIVE to working_directory (plus the
    # working_directory itself), so the caller can resolve it unambiguously without the response
    # leaking absolute host filesystem structure. The activity log below keeps the absolute path
    # for server-side debugging.
    #
    # Both derive from the path write_new_export created, not the one requested: on a collision
    # they differ, and reporting the requested name would hand the customer another export's file.
    rel_path = destination.name
    abs_path = str(destination)

    message = f"Exported {len(stories)} user story(ies) across {epic_count} epic(s) to {rel_path}"

    log_warning = _record_activity(
        sra_dir, fmt, abs_path, len(stories), epic_count, skipped_count, message, now
    )

    data = {
        "exported": True,
        "file_path": rel_path,
        "working_directory": working_dir,
        "format": fmt,
        "story_count": len(stories),
        "epic_count": epic_count,
        "skipped_count": skipped_count,
        "message": message,
    }
    # Surface a failed audit-log append as a non-fatal warning so the customer knows their audit
    # trail has a gap, without failing the export itself (the file they asked for was written).
    if log_warning:
        data["warnings"] = [
            f"Export succeeded but the activity log could not be updated: {log_warning}"
        ]
    return success_response(data)


def _record_activity(
    sra_dir: Path,
    fmt: str,
    file_path: str,
    story_count: int,
    epic_count: int,
    skipped_count: int,
    summary: str,
    now: datetime,
) -> Optional[str]:
    """Append this export to the .sra/activity-log.jsonl audit trail (non-fatal on failure).

    Builds the canonical activity-log record via the shared build_activity_record so this writer and
    log_activity emit the identical ten-key schema (same session_id, same microsecond timestamp
    format) — no per-writer schema drift. Export-specific fields (format, file_path, and the
    counts) are added on top of the ten canonical keys, which the builder permits.

    The audit trail is not the deliverable: a failed append (full disk, read-only .sra) does not
    fail the export — the customer keeps the file they already have — but the failure is both
    logged and returned so the caller can surface it as a non-fatal warning. ``now`` is reused so
    the log timestamp matches the export file's.

    Args:
        sra_dir: The project's .sra directory.
        fmt: The export format.
        file_path: Absolute path of the written export file.
        story_count: Number of stories exported.
        epic_count: Number of distinct epics exported.
        skipped_count: Number of malformed story entries dropped.
        summary: The human-readable export summary (same string as the response message).
        now: The shared UTC timestamp for this export.

    Returns:
        None on success, or the append error message so the caller can warn the customer.
    """
    # session_id groups this export with the rest of the session's activity, matching what
    # log_activity records. Under the MCP server it is already set (once, at startup); a direct
    # library call with no session gets one here so the field is never null.
    #
    # Schema note for consumers: this writer previously emitted no session_id, so a log file that
    # predates this change has lines without the key. New lines always carry it. That is
    # forward-compatible for writers but a reader mixing old and new lines should use
    # record.get("session_id"), not record["session_id"], to avoid a KeyError on the old ones.
    session_id = get_correlation_id() or set_correlation_id()
    record = build_activity_record(
        event_type="export",
        summary=summary,
        session_id=session_id,
        timestamp=now,
        tool_name="export_user_stories",
    )
    # Writer-specific fields on top of the canonical ten keys (build_activity_record allows this).
    record.update(
        {
            "format": fmt,
            "file_path": file_path,
            "story_count": story_count,
            "epic_count": epic_count,
            "skipped_count": skipped_count,
        }
    )
    log_error: Optional[str] = append_jsonl_line(sra_dir / _ACTIVITY_LOG_FILE, record)
    if log_error:
        logger.warning("Could not append to the activity log: %s", for_log(log_error))
    return log_error
