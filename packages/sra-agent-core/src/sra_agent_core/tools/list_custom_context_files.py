# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Discover customer documents staged in ``.sra/custom-context/`` for KB ingestion.

The discovery half of the custom-context flow: the agent calls this tool, presents the list,
and only ingests after explicit customer confirmation.

Consistency with ``ingest_custom_context`` — the guarantee runs one way, that nothing shown for
confirmation would be refused on upload:
- The scan recurses, since the uploader keys nested files by their sandbox-relative path.
- Paths are resolved and re-checked against the sandbox, so a symlink escaping the sandbox is
  skipped here just as the uploader rejects it — the customer is never shown a file that
  confirmation could not act on.
- The type allowlist and sandbox directory name come from ``_context_io``.
- The converse does not hold: the walk keeps ``followlinks=False``, so a *directory* symlink is
  listed as an entry but never descended into, while the uploader accepts an explicit path through
  it (it resolves inside the sandbox). Files under such a link are therefore ingestible but not
  discovered here, so they will not appear in the list the customer confirms.

``last_modified`` is emitted so the agent can detect updated documents against
``.sra/activity-log.jsonl`` at session start.
"""

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from stat import S_ISREG
from typing import Any, Dict, List, Set, Tuple

from strands import tool

from sra_agent_core.helpers import ToolResponse, resolve_working_dir, success_response
from sra_agent_core.tools._context_io import (
    CUSTOM_CONTEXT_DIR,
    MAX_CONTEXT_FILE_BYTES,
    SUPPORTED_CONTEXT_EXTENSIONS,
    custom_context_refusal,
    get_sra_dir,
    is_within_sandbox,
    oversize_reason,
    staged_file_refusal,
    unreadable_path_reason,
    unsupported_type_reason,
)

logger = logging.getLogger(__name__)

# Deliberately unbounded: every staged entry is reported. The listing is what the customer
# confirms before ingestion, so a clipped list would be confirmed as if complete — with no
# continuation parameter it would be terminal, not resumable.


def _walk_sandbox(custom_dir: Path) -> Tuple[List[Path], List[Dict[str, str]]]:
    """Collect every entry under the sandbox, plus one skip record per directory it could not read.

    Not ``rglob``: its traversal swallows every OSError it hits, so an unreadable subdirectory
    silently omits every file beneath it — and a short listing is confirmed as if complete, since
    this list is what the customer approves before ingestion. An ``onerror`` handler turns that
    omission into a reported ``skipped`` entry instead.

    ``followlinks`` keeps its default False, so a directory symlink is yielded as an entry but
    never recursed into and a cycle cannot make the walk unbounded (the caller's guard survives
    resolving one).

    Args:
        custom_dir: The resolved sandbox to walk.

    Returns:
        An ``(entries, skipped)`` pair: every path found, sorted for a stable presentation order,
        and the ``{"name", "path", "reason"}`` records for directories that could not be read.
    """
    entries: List[Path] = []
    skipped: List[Dict[str, str]] = []

    def note_error(exc: OSError) -> None:
        # exc.filename is the directory scandir failed on; fall back to the sandbox root, which is
        # the only path that can fail before the first entry is known.
        target = Path(exc.filename) if exc.filename else custom_dir
        skipped.append(
            {"name": target.name, "path": str(target), "reason": unreadable_path_reason(exc)}
        )

    # os.walk, not Path.walk, which needs Python 3.12: requires-python is enforced only by an
    # installer, not when the package runs from source. onerror takes the same OSError on_error
    # would have.
    for dirpath, dirnames, filenames in os.walk(custom_dir, onerror=note_error):
        base = Path(dirpath)
        entries.extend(base / name for name in dirnames)
        entries.extend(base / name for name in filenames)
    return sorted(entries), skipped


@tool
def list_custom_context_files(working_directory: str = "") -> ToolResponse:
    """List documents staged in ``.sra/custom-context/`` awaiting Knowledge Base ingestion.

    Call this before every ingestion flow, and at session start to detect new or updated
    documents. Present the returned files and sizes to the customer and get explicit
    confirmation before calling ``ingest_custom_context`` with the paths to ingest.

    Files the Knowledge Base cannot index, an unsupported type or a file over 50 MiB, are reported
    separately under ``skipped`` so the customer can be told they will not be ingested. So is a
    file another user owns or that has a second hard link. An absent or empty directory is not an
    error — it returns empty lists.

    Every staged entry is reported; the listing is not capped or truncated, because it is what
    the customer confirms before ingestion and a partial list would be confirmed as if complete.

    Args:
        working_directory: Base directory holding the ``.sra`` folder. Defaults to the session's
            working directory.

    Returns:
        On success: {"status": "success", "data": {"files": [{"name", "path", "size_bytes",
            "last_modified"}], "count": int, "skipped": [{"name", "path", "reason"}],
            "skipped_count": int, "directory": str}}
        On failure: {"status": "error", "error_type": "validation", "message": "..."}
    """
    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error:
        return dir_error

    state_refusal = custom_context_refusal(get_sra_dir(effective_dir))
    if state_refusal is not None:
        return state_refusal
    custom_dir = (get_sra_dir(effective_dir) / CUSTOM_CONTEXT_DIR).resolve()

    files: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    # Resolved paths already reported, so a symlink and its target inside the sandbox — which
    # resolve to one file — are listed once rather than twice under two names. The uploader
    # dedups the same way, so the two halves agree on the count they present and act on.
    seen: Set[Path] = set()

    # An absent directory is the normal pre-first-use state, so report it as empty rather than
    # as a failure the agent has to explain away at session start.
    if custom_dir.is_dir():
        # The traversal reports what it could not read rather than dropping it silently; see
        # _walk_sandbox, which also owns the sort.
        entries, unreadable_dirs = _walk_sandbox(custom_dir)
        skipped.extend(unreadable_dirs)
        for entry in entries:
            # One guarded stat covers resolution, the is-a-file test, and the metadata read.
            # Path.is_file() would itself stat and only swallows ENOENT/ENOTDIR-class errors —
            # EACCES propagates — so testing it outside this block would let an unreadable file
            # raise out of the tool instead of being reported as skipped. S_ISREG reuses the
            # stat already taken rather than paying a second syscall.
            # RuntimeError joins OSError because resolve() raises it, not an OSError, on a symlink
            # cycle; a cycle staged in the sandbox is walked as an ordinary entry, so without it one
            # bad link ends the whole listing.
            try:
                resolved = entry.resolve()
                info = resolved.stat()
                is_regular_file = S_ISREG(info.st_mode)
            except (OSError, RuntimeError) as exc:
                # Unreadable or removed mid-scan. Reported rather than dropped so the customer is
                # not silently missing a file they can see in the directory. relative_to may not
                # be computable if resolution failed, so fall back to the bare filename.
                skipped.append(
                    {"name": entry.name, "path": str(entry), "reason": unreadable_path_reason(exc)}
                )
                continue

            # Same sandbox guard as the uploader: a symlink whose target escapes the sandbox is
            # not listed, so confirmation can never be given for a file that would be rejected.
            if not is_within_sandbox(resolved, custom_dir):
                continue
            if not is_regular_file:
                continue

            # Collapse a symlink and its in-sandbox target to one entry — both resolve here to
            # the same path, so the second occurrence in the sorted walk is dropped.
            if resolved in seen:
                continue
            seen.add(resolved)

            name = resolved.relative_to(custom_dir).as_posix()
            # The same per-file refusal the uploader makes, so a file it would reject is not
            # offered for confirmation.
            refusal = staged_file_refusal(resolved)
            if refusal is not None:
                skipped.append({"name": name, "path": str(resolved), "reason": refusal})
                continue
            # Same reason string the uploader rejects with, shared via unsupported_type_reason so
            # the two halves cannot word it — or list the supported types — differently.
            if resolved.suffix.lower() not in SUPPORTED_CONTEXT_EXTENSIONS:
                skipped.append(
                    {
                        "name": name,
                        "path": str(resolved),
                        "reason": unsupported_type_reason(resolved),
                    }
                )
                continue
            if info.st_size > MAX_CONTEXT_FILE_BYTES:
                skipped.append(
                    {"name": name, "path": str(resolved), "reason": oversize_reason(info.st_size)}
                )
                continue

            files.append(
                {
                    "name": name,
                    "path": str(resolved),
                    "size_bytes": info.st_size,
                    # UTC ISO 8601, matching every other timestamp this package emits, so the
                    # activity-log comparison is a like-for-like compare.
                    "last_modified": datetime.fromtimestamp(
                        info.st_mtime, tz=timezone.utc
                    ).isoformat(),
                }
            )

    logger.info(
        "Listed %d ingestable file(s) and %d skipped in %s",
        len(files),
        len(skipped),
        custom_dir,
    )

    return success_response(
        {
            "files": files,
            "count": len(files),
            "skipped": skipped,
            "skipped_count": len(skipped),
            "directory": str(custom_dir),
        }
    )
