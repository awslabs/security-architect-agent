# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The session directory of a server started by an Agent Plugins host.

When ``PLUGIN_ROOT`` names a directory, nothing is written to the process's working directory,
wherever the host started it. Tools that read or write ``.sra/`` return a validation error until a
call passes a ``working_directory`` that set_session_directory accepts, which then becomes the
session directory. Tool activity before that is held in memory and written to the session
directory's activity log once it is set.
"""

import logging
import os
import threading
from pathlib import Path
from typing import Callable, List, Optional

from sra_agent_core.helpers import (
    ErrorResponse,
    ToolActivity,
    set_activity_sink,
    set_session_directory,
    validation_error,
)
from sra_agent_core.tools._activity_sink import build_activity_sink

logger = logging.getLogger(__name__)

PLUGIN_ROOT_VARIABLE = "PLUGIN_ROOT"
# The most activity records held before the session directory is set; later ones are counted only.
PENDING_ACTIVITY_LIMIT = 1000

DIRECTORY_REQUIRED_MESSAGE = (
    "This session has no working directory yet. Call the tool again with working_directory set to "
    "the absolute path of the folder the user has open, for example in sra_load_context; that "
    "folder, or a folder under it, is then the only place the tools read or write, including "
    ".sra/, for the rest of the session."
)
GAP_ANALYSIS_DIRECTORY_MESSAGE = (
    "This session has no working directory yet. Call sra_load_context with working_directory set "
    "to the absolute path of the folder the user has open, then run the gap analysis again."
)


class _Session:
    """The activity sink of a server started with PLUGIN_ROOT naming a directory.

    hold is the installed activity sink for the life of the session. It keeps records until bind
    sets the session directory, then passes each one to the activity log there. Both run under
    one lock, so the log lists records in the order hold received them.

    Attributes:
        plugin_root: The resolved plugin root.
    """

    def __init__(self, plugin_root: str) -> None:
        """Create the session with no pending activity.

        Args:
            plugin_root: The resolved plugin root.
        """
        self.plugin_root = plugin_root
        self._pending: List[ToolActivity] = []
        self._dropped = 0
        self._bound = False
        self._sink: Optional[Callable[[ToolActivity], None]] = None
        self._lock = threading.Lock()

    def hold(self, activity: ToolActivity) -> None:
        """Keep one activity record, or pass it to the activity log once the session is bound.

        After a bind for which build_activity_sink returned no sink, the record is dropped; bind
        logged a warning when that happened.

        Args:
            activity: The record to keep or pass on.
        """
        with self._lock:
            if self._sink is not None:
                self._sink(activity)
            elif self._bound:
                return
            elif len(self._pending) < PENDING_ACTIVITY_LIMIT:
                self._pending.append(activity)
            else:
                self._dropped += 1

    def bound(self) -> bool:
        """Return whether bind has finished setting the session directory."""
        with self._lock:
            return self._bound

    def refuse_plugin_root(self, working_directory: str) -> Optional[ErrorResponse]:
        """Return a validation error when *working_directory* resolves inside the plugin root.

        Args:
            working_directory: The directory a tool call passed.

        Returns:
            The validation error, or None when the directory is outside the plugin root.
        """
        try:
            inside = Path(working_directory.strip()).resolve().is_relative_to(self.plugin_root)
        except (OSError, RuntimeError, ValueError):
            inside = False
        if not inside:
            return None
        return validation_error(
            f"working_directory is inside the plugin's install folder {self.plugin_root}. "
            "Pass the folder the user has open instead."
        )

    def bind(self, working_directory: str) -> Optional[ErrorResponse]:
        """Set the session directory and write the held records to its activity log.

        Runs under the lock, so hold and bound() wait until the held records are written.

        Args:
            working_directory: The directory a tool call passed.

        Returns:
            A validation error when the directory is rejected, else None.
        """
        with self._lock:
            if self._bound:
                return None
            resolved, error = set_session_directory(working_directory)
            if error is not None:
                return error
            logger.info("Session directory set to %s; .sra/ is written there", resolved)
            sink = build_activity_sink()
            pending, dropped = self._pending, self._dropped
            self._pending, self._dropped = [], 0
            self._bound = True
            if sink is None:
                if pending or dropped:
                    logger.warning(
                        "%d tool calls made before the session directory was set are not in the "
                        "activity log (no activity sink available)",
                        len(pending) + dropped,
                    )
                logger.warning(
                    "Tool calls in this session are not written to the activity log (no "
                    "activity sink available)"
                )
                return None
            for activity in pending:
                try:
                    sink(activity)
                except Exception:
                    logger.error(
                        "failed to write held activity for %s",
                        activity.get("tool_name"),
                        exc_info=True,
                    )
            if dropped:
                logger.warning(
                    "%d tool calls made before the session directory was set are not in the "
                    "activity log",
                    dropped,
                )
            self._sink = sink
        return None


_session: Optional[_Session] = None


def resolved_plugin_root() -> Optional[str]:
    """Return the resolved PLUGIN_ROOT, or None when it is unset, blank or not a directory."""
    root = os.environ.get(PLUGIN_ROOT_VARIABLE, "").strip()
    if not root:
        return None
    try:
        resolved = Path(root).resolve()
    except (OSError, RuntimeError):
        return None
    return str(resolved) if resolved.is_dir() else None


def start(plugin_root: str) -> None:
    """Hold tool activity in memory until a tool call sets the session directory.

    Args:
        plugin_root: The resolved plugin root, from resolved_plugin_root().
    """
    global _session
    _session = _Session(plugin_root)
    set_activity_sink(_session.hold)


def stop() -> None:
    """Forget the session started by start(), and clear the activity sink it installed."""
    global _session
    if _session is not None:
        set_activity_sink(None)
    _session = None


def admit(
    working_directory: str, needs_directory: bool, *, message: str = DIRECTORY_REQUIRED_MESSAGE
) -> Optional[ErrorResponse]:
    """Decide whether a tool call may run, setting the session directory from it when it can.

    Every call is admitted when start() was not called. Otherwise a working_directory that is not an
    absolute path, or that is inside the plugin root, is refused on every call; ``~`` is not
    expanded. Once the session directory is set, every other call is admitted. Before that, a
    non-blank working_directory is passed to set_session_directory, and a call without one is
    refused when the tool reads or writes ``.sra/``.

    Args:
        working_directory: The call's working_directory argument, or "" when it has none.
        needs_directory: Whether the tool reads or writes ``.sra/``.
        message: The validation error's message when the call is refused.

    Returns:
        The validation error to return instead of running the tool, or None to run it.
    """
    session = _session
    if session is None:
        return None
    given = working_directory.strip() if working_directory else ""
    if given and not os.path.isabs(given):
        return validation_error(
            f"working_directory must be an absolute path, and ~ is not expanded: {given}. Pass "
            "the absolute path of the folder the user has open."
        )
    if given:
        refusal = session.refuse_plugin_root(given)
        if refusal is not None:
            return refusal
    if session.bound():
        return None
    if given:
        return session.bind(given)
    if needs_directory:
        return validation_error(message)
    return None
