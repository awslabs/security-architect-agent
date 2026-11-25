# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reset tool for Security Architect Agent for AWS: back up and clear the assessment state in .sra/.

Puts a workspace back to before an assessment was run -- e.g. to pivot to a different org or a
different account -- by clearing the files ``load_sra_context`` reads to reconstruct a session
(the shared ``SESSION_FILES``: ``context.json``, ``findings.json``, ``user-stories.json``). Each
existing file is copied to a timestamped ``<name>.backup-<ts>.json`` first, byte-for-byte, so the
customer can restore it by renaming the backup back. The activity log is the audit trail: it is
never cleared, and a successful reset appends a ``context_reset`` event to it so the reset itself
is on record. Ingested custom context is left alone too (re-ingesting is expensive and it is not
assessment output). Gated: nothing is touched unless ``customer_confirmed`` is True.

Reuses the shared primitives rather than re-implementing them: ``filename_stamp`` for the
timestamp, ``copy_new`` for the collision-safe byte-exact backup, and ``backup_name`` /
``new_context`` / ``SESSION_FILES`` from ``_context_io`` for the .sra layout.
"""

import json
import logging
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import List, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    ToolResponse,
    append_jsonl_line,
    copy_new,
    filename_stamp,
    require_confirmation,
    resolve_working_dir,
    retry_sharing_violation,
    success_response,
    unexpected_error,
    write_text_atomic,
)
from sra_agent_core.helpers.observability import get_correlation_id
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._activity_log import build_activity_record
from sra_agent_core.tools._approved_regions import forget_report
from sra_agent_core.tools._context_io import (
    _ACTIVITY_LOG_FILE,
    _CONTEXT_FILE,
    _SRA_DIR,
    SESSION_FILES,
    backup_name,
    get_sra_dir,
    new_context,
    sra_refusal,
    sra_state_lock,
    sra_state_unlocked,
)

logger = logging.getLogger(__name__)

# What confirming the reset means, said in the error the agent must not begin an assessment before.
_RECOVERY_HINT = "Do not begin an assessment; re-run the reset."


def _existing_session_files(sra_dir: Path) -> List[str]:
    """The SESSION_FILES that currently exist in sra_dir -- what a reset would back up and clear."""
    return [name for name in SESSION_FILES if (sra_dir / name).is_file()]


def _back_up(sra_dir: Path, names: List[str], stamp: str) -> Tuple[List[str], Optional[str]]:
    """Copy each file to a collision-safe ``.sra/<name>.backup-<stamp>.json``, byte-for-byte.

    Copies (never re-serializes) so a corrupt or non-UTF-8 file is preserved exactly, and via
    ``copy_new`` so a same-second backup never overwrites an earlier one. Done for every file
    BEFORE anything is cleared, so a failure here loses nothing.

    A source that vanished between the existence check and here is skipped, not an error: its
    absence is already the desired end state, the same reasoning ``_clear`` applies with
    ``missing_ok``. Any other failure removes the backups already written before returning, so a
    partial failure leaves no orphan backup behind -- consistent with the caller then reporting
    that nothing was reset.

    Returns:
        (backup_paths, error). On success, the ``.sra``-relative paths written. On failure,
        ``([], error message)`` with nothing left on disk; the caller must not clear anything when
        the error is set.
    """
    written_paths: List[Path] = []
    for name in names:
        try:
            written = copy_new(sra_dir / name, sra_dir / backup_name(name, stamp))
        except FileNotFoundError:
            # Vanished between the existence check and here -- already the desired end state.
            continue
        except OSError as e:
            for path in written_paths:
                try:
                    path.unlink(missing_ok=True)
                except OSError:  # pragma: no cover - cleanup-of-cleanup; the original error wins
                    pass
            return [], f"Cannot back up {name}: {quote_untrusted(str(e))}"
        written_paths.append(written)
    # Relative to working_directory, deliberately: the success ``message`` phrases everything under
    # ``.sra/`` and the caller supplied working_directory, so a path relative to it is unambiguous
    # in that context. Matches save_user_stories (also .sra-relative); the export tools, which write
    # to the project root rather than into .sra/, use absolute paths for the opposite reason.
    return [f"{_SRA_DIR}/{path.name}" for path in written_paths], None


def _clear(sra_dir: Path, names: List[str], now: datetime) -> Optional[str]:
    """Clear the backed-up session files: remove findings/user-stories first, reinit context last.

    Order matters. If context.json were reinitialized first and a later clear failed, a fresh empty
    context would sit beside the previous org's findings.json, and record_findings would merge the
    next assessment's rows into it. Removing findings/user-stories first and reinitializing context
    last means a mid-way failure leaves "old interview, no findings" -- never mixed-org state.

    Returns:
        An error message on the first failure, else None.
    """
    for name in names:
        if name == _CONTEXT_FILE:
            continue  # reinitialized last, below
        try:
            # missing_ok: a file that vanished between the existence check and here is the desired
            # end state, not an error.
            retry_sharing_violation(partial((sra_dir / name).unlink, missing_ok=True))
        except OSError as e:
            return f"Cannot clear {name}: {quote_untrusted(str(e))}"
    if _CONTEXT_FILE in names:
        # context.json is reinitialized to an empty context object, not deleted like the other two:
        # a workspace is expected to always carry a context.json (save/load treat it as the
        # anchor). findings/user-stories, by contrast, are created on demand, so their absence IS
        # the pre-assessment state.
        serialized = json.dumps(new_context(now), indent=2, ensure_ascii=False) + "\n"
        write_error = write_text_atomic(sra_dir / _CONTEXT_FILE, serialized)
        if write_error:
            return f"Cannot reinitialize {_CONTEXT_FILE}: {write_error}"
    return None


def _record_reset(sra_dir: Path, moment: datetime, summary: str) -> None:
    """Append a canonical context_reset event to this workspace's activity log (best-effort).

    Written on EVERY successful reset -- an actual reset and the "nothing to reset" no-op alike --
    because reset_sra_state is in _SELF_LOGGING_TOOLS: the activity sink skips a self-logging tool's
    success tool_call, so a success path that wrote nothing here would leave that call with no audit
    record at all. A canonical ten-key record via build_activity_record (unlike save_user_stories'
    raw supplementary line), written to sra_dir -- this call's own working directory, not the sink's
    install-time fixed cwd -- so a reset of a non-cwd workspace is recorded in the .sra it reset.
    Best-effort: the reset already happened (or there was nothing to do), so an append failure is a
    warning, never a reported failure. append_jsonl_line creates .sra if absent, so a no-op on a
    never-used workspace writes just this one audit line -- recording that a reset was invoked.

    Args:
        sra_dir: The .sra directory whose activity-log.jsonl to append to.
        moment: The event timestamp -- the reset's own ``now``, so the event and any backups agree.
        summary: The human-readable one-line description of what the reset did.
    """
    log_error = append_jsonl_line(
        sra_dir / _ACTIVITY_LOG_FILE,
        build_activity_record(
            event_type="context_reset",
            summary=summary,
            session_id=get_correlation_id() or "",
            timestamp=moment,
            tool_name="reset_sra_state",
        ),
    )
    if log_error:
        logger.warning(
            "Could not append the reset event to the activity log: %s", for_log(log_error)
        )


@tool
def reset_sra_state(working_directory: str = "", customer_confirmed: bool = False) -> ToolResponse:
    """Back up and clear the SRA assessment state in .sra/, returning it to pre-assessment.

    Use this to start over -- e.g. to assess a different organization or account. Clears the files
    that make up a session: context.json (the interview), findings.json (the assessment history),
    and user-stories.json (the plan). The activity log and any ingested custom context are NOT
    cleared. When the customer is pivoting to a different organization, remind them that retained
    custom documents may need re-evaluation for the new org.

    Writes nothing unless customer_confirmed is True. Called without it, this returns what would be
    reset and where each backup would go, for you to put to the customer, and touches nothing.

    Before clearing, each file that exists is copied to .sra/<name>.backup-<timestamp>.json; the
    customer can undo the reset by renaming a backup back to its original name. If no state files
    exist, this is a no-op. If a backup cannot be written, nothing is cleared. A new dry run of
    this tool replaces its earlier one, so the one to confirm is the dry run you presented last.

    Args:
        working_directory: Base directory containing the .sra folder. Defaults to the session's
            working directory if not specified.
        customer_confirmed: Set True only after presenting what will be written to the customer and
            receiving their explicit approval. Send it only on a call that repeats, with the same
            values, the dry run this tool just returned. Here that is the backups this writes and
            the files it clears (context.json, findings.json, user-stories.json); present both.
            Called without it, this clears nothing and returns what it would have done.

    Returns:
        On success: {"status": "success", "data": {"reset_files": [...], "backup_paths": [...],
            "message": "..."}}. reset_files/backup_paths are empty when there was nothing to reset;
            message names the backup paths and how to undo, so the customer is told even on a
            client that drops the steering prompt.
        On failure: {"status": "error", "error_type": "validation"|"unexpected", "message": "..."}
        Unconfirmed: {"status": "error", "error_type": "confirmation_required", "message": "..."}
    """
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        return error

    sra_dir = get_sra_dir(effective_dir)

    # Hold the state lock across the whole existence-check -> back up -> clear sequence: tool calls
    # are dispatched concurrently (see sra-agent-mcp), so without it a parallel record_findings or
    # save could create or rewrite a session file between the check and the backup, and the reset
    # would either miss it or race its write. The lock is uncontended in the normal single-request
    # case; an unconfirmed dry run takes it only to read what exists, which is momentary.
    with sra_state_lock():
        state_refusal = sra_refusal(sra_dir, *SESSION_FILES)
        if state_refusal is not None:
            return state_refusal
        existing = _existing_session_files(sra_dir)

        # Gated FIRST -- before anything touches the filesystem, including the audit line the no-op
        # path writes below. An unconfirmed call is a dry run: it returns the refusal (audited by
        # the sink as a tool_error) and creates nothing, not even .sra/. Gating after the no-op
        # check would let an unconfirmed reset of a workspace with no session files create
        # .sra/activity-log.jsonl via that audit write -- a refusal that changed the project. The
        # summary reads against what exists so the customer approves a concrete reading of it
        # (human_gating.txt) rather than a guess.
        refusal = require_confirmation(
            customer_confirmed,
            tool="reset_sra_state",
            summary=(
                (
                    f"Would write backups of {', '.join(existing)} to "
                    f"{_SRA_DIR}/<name>.backup-<timestamp>.json in "
                    f"{quote_untrusted(effective_dir)}, then reset "
                    f"{_SRA_DIR}/ to before an assessment by clearing them. The activity log and "
                    f"any ingested context are kept."
                )
                if existing
                else (
                    f"Would reset {_SRA_DIR}/ in {quote_untrusted(effective_dir)} to before an "
                    "assessment, but no SRA state was found, so nothing would be cleared."
                )
            ),
            payload={"sra_dir": sra_dir},
            state={"existing": existing},
            scope=str(sra_dir),
            # The person may take minutes to answer, so the lock is released while they are asked
            # and the files are listed again before anything is backed up or cleared.
            while_asking=sra_state_unlocked,
            recheck=lambda: {"existing": _existing_session_files(sra_dir)},
        )
        if refusal is not None:
            return refusal
        # The lock was released while the person was asked, so the link and owner checks run
        # again before anything is backed up or cleared.
        state_refusal = sra_refusal(sra_dir, *SESSION_FILES)
        if state_refusal is not None:
            return state_refusal
        # One timestamp for the rest of the call, so the context_reset event, any backups, and a
        # fresh context all agree. Taken once the person has approved, since they may answer
        # minutes after the dry run.
        now = datetime.now(timezone.utc)

        if existing:
            backups, backup_error = _back_up(sra_dir, existing, filename_stamp(now))
            if backup_error:
                return unexpected_error(f"{backup_error}. Nothing was reset. {_RECOVERY_HINT}")

            clear_error = _clear(sra_dir, existing, now)
            if clear_error:
                # Backups already exist, so the customer can recover; tell them where and how.
                return unexpected_error(
                    f"{clear_error}. The backups are safe at: {', '.join(backups)}. "
                    f"{_RECOVERY_HINT}"
                )

        # Forgets this project's regions report under the state lock. It is held in process, not
        # in .sra/, so clearing the files above leaves it.
        forget_report(effective_dir)

    # Confirmed. Both success paths -- the no-op and an actual reset -- record a context_reset event
    # (append-only, so outside the lock) and return success.
    if not existing:
        _record_reset(sra_dir, now, "Reset requested but no SRA state was found; nothing cleared.")
        return success_response(
            {
                "reset_files": [],
                "backup_paths": [],
                "message": "Nothing to reset: no SRA state found.",
            }
        )

    logger.info("Reset %s in %s (backed up to %s)", ", ".join(existing), sra_dir, backups)
    _record_reset(
        sra_dir,
        now,
        f"Reset {_SRA_DIR}: cleared {', '.join(existing)}; previous state backed up to "
        f"{', '.join(backups)}.",
    )
    return success_response(
        {
            "reset_files": existing,
            "backup_paths": backups,
            "message": (
                f"Reset complete. Previous state saved to {', '.join(backups)}; rename one back to "
                f"its original name to undo the reset. The activity log and any ingested custom "
                f"context were kept."
            ),
        }
    )
