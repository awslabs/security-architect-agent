# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Local filesystem primitives for the agent's tools.

Not exposed as @tool functions. Bounded JSON reads, atomic text writes, and working
directory validation, the filesystem counterpart to safe_call's AWS call plumbing.

Nothing here knows what the agent persists or where. Callers supply the path; this module
enforces the size limit, the not-a-dict check, the error classification, and the
allowlist/denylist path guards identically for every file the agent touches. The layout of
the .sra/ state store lives in tools/_context_io.py, which builds on these primitives.
"""

import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Set, TextIO, Tuple, TypeVar

from sra_agent_core.helpers.contracts import ErrorResponse
from sra_agent_core.helpers.response import validation_error
from sra_agent_core.helpers.untrusted import quote_untrusted

logger = logging.getLogger(__name__)

# Maximum file size (10 MB) to prevent unbounded memory consumption. Enforced in
# _parse_json_object, which every JSON read goes through: including a read-merge-write cycle,
# which would otherwise load an arbitrarily large file into memory and write it back out,
# growing it further on each call.
MAX_JSON_FILE_SIZE_BYTES = 10 * 1024 * 1024

# ---------------------------------------------------------------------------
# Path validation: allowlist and denylist
# ---------------------------------------------------------------------------
# Primary defence: the resolved path must sit under an *allowed* root. With a session directory
# set, that directory is the only one. Without one, the roots are the user's home directory, the
# current working directory and the temp directory. This catches any path the LLM might
# hallucinate regardless of OS, including macOS where /etc resolves to /private/etc and would
# bypass a Linux-centric denylist.
#
# Secondary defence: when an allowed root itself sits inside a system directory
# (a cwd of /usr/local, say), the denylist still catches the most dangerous
# system directories as a belt-and-suspenders fallback.
# ---------------------------------------------------------------------------

_BLOCKED_PREFIXES = (
    "/etc",
    # macOS: /etc is a symlink to /private/etc, and the check runs on the resolved path.
    # /private/var is deliberately absent -- it holds the macOS temp directory, an allowed root.
    "/private/etc",
    "/var",
    "/proc",
    "/sys",
    "/root",
    "/dev",
    "/run",
    "/boot",
    "/usr",
    "/lib",
)

# The resolved directory set by set_session_directory, or None.
_session_directory: Optional[str] = None


def _blocked_prefix_of(resolved: str) -> Optional[str]:
    """Return the entry of _BLOCKED_PREFIXES that *resolved* is or sits under, or None."""
    for prefix in _BLOCKED_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return prefix
    return None


def _session_roots() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """Return (as_given, resolved) session roots.

    as_given holds the home directory as given and with symlinks resolved; resolved holds the
    home and temp directories with symlinks resolved. Filesystem roots are left out of both.
    """
    as_given: List[str] = []
    resolved: List[str] = []
    try:
        home = Path.home()
        as_given += [os.path.abspath(home), str(home.resolve())]
        resolved.append(str(home.resolve()))
    except (OSError, RuntimeError):
        pass
    try:
        resolved.append(str(Path(tempfile.gettempdir()).resolve()))
    except (OSError, RuntimeError):
        pass

    def kept(roots: List[str]) -> Tuple[str, ...]:
        return tuple(r for r in dict.fromkeys(roots) if os.path.dirname(r) != r)

    return kept(as_given), kept(resolved)


def set_session_directory(directory: str) -> Tuple[str, Optional[ErrorResponse]]:
    """Make *directory* the session's default working directory and its only allowed root.

    From then on resolve_working_dir accepts only this directory and paths under it. The home,
    temp and process working directories stop being allowed roots. The directory must exist and
    contain no ``..`` segment. With symlinks resolved, it must sit under the home or temp
    directory, or, as given, under the home directory. Its resolved path must not be a filesystem
    root or a blocked system path, and must not be the home or temp directory. A folder outside the
    resolved home directory must not contain either of them. The process's working directory is
    not one of the roots this function accepts a directory under. On error the session directory is
    left unchanged.

    Args:
        directory: The directory to use.

    Returns:
        Tuple of (resolved_dir, error). error is None when the directory was set.
    """
    candidate = directory.strip() if directory else ""
    if not candidate or not os.path.isdir(candidate):
        return candidate, validation_error(
            f"working_directory does not exist or is not a directory: {quote_untrusted(candidate)}"
        )
    if ".." in Path(candidate).parts:
        return candidate, validation_error(
            f"working_directory must not contain '..': {quote_untrusted(candidate)}"
        )
    resolved = str(Path(candidate).resolve())
    if os.path.dirname(resolved) == resolved:
        return resolved, validation_error(
            f"working_directory resolves to a filesystem root: {quote_untrusted(resolved)}"
        )
    if _blocked_prefix_of(resolved):
        return resolved, validation_error(
            f"working_directory resolves to a blocked system path: {quote_untrusted(resolved)}"
        )
    # A symlink under home admits its target (~/code -> /mnt/data/code); the denylist above has
    # already been applied to the resolved path.
    given = os.path.abspath(candidate)
    as_given_roots, resolved_roots = _session_roots()
    if not (
        any(_is_under(resolved, root) for root in resolved_roots)
        or any(_is_under(given, root) for root in as_given_roots)
    ):
        return resolved, validation_error(
            "working_directory is outside the home and temp directories: "
            f"{quote_untrusted(candidate)}"
        )
    # Refuses the home and temp directories themselves. Folders under them are accepted.
    if resolved in resolved_roots or given in as_given_roots:
        return resolved, validation_error(
            f"working_directory is the home or temp directory itself, which would leave every "
            f"project inside it reachable: {quote_untrusted(candidate)}. Open a project folder "
            f"under it instead. "
            f"If you have already been working in this folder, move its .sra directory into the "
            f"project folder you open, so the context and findings already recorded come with you."
        )
    # A link under home can resolve to a folder above it (~/all -> /home), which passes the checks
    # above, so a folder that contains home or temp is refused too. A folder under home cannot
    # contain home, and may hold the temp directory (TMPDIR=<project>/.tmp).
    try:
        resolved_home: Optional[str] = str(Path.home().resolve())
    except (OSError, RuntimeError):
        resolved_home = None
    under_home = resolved_home is not None and _is_under(resolved, resolved_home)
    if not under_home and any(_is_under(root, resolved) for root in resolved_roots):
        return resolved, validation_error(
            f"working_directory contains the home or temp directory, which would leave every "
            f"project inside it reachable: {quote_untrusted(candidate)}. Open a project folder "
            f"under it instead. "
            f"If you have already been working in this folder, move its .sra directory into the "
            f"project folder you open."
        )
    global _session_directory
    _session_directory = resolved
    return resolved, None


def clear_session_directory() -> None:
    """Unset the session directory, so the default working directory is the process cwd again, for
    tests."""
    global _session_directory
    _session_directory = None


def session_directory() -> Optional[str]:
    """Return the directory set by set_session_directory, or None."""
    return _session_directory


def default_working_dir() -> str:
    """Return the session directory when one is set, else the process's working directory."""
    return _session_directory if _session_directory is not None else os.getcwd()


def _get_allowed_roots() -> Tuple[str, ...]:
    """Return resolved roots under which agent-written files may live.

    With a session directory set, it is the only root, so a call cannot reach another project in
    the home or temp directory. Otherwise the roots are the user's home directory, the current
    working directory and the system temp directory. All are resolved to canonical paths so
    symlinks cannot bypass the check.
    """
    if _session_directory is not None:
        # Resolved, and never a filesystem root: set_session_directory refuses one.
        return (_session_directory,)

    roots = []

    try:
        # Windows: Path.home() raises RuntimeError when USERPROFILE and HOMEPATH are unset.
        roots.append(str(Path.home().resolve()))
    except (OSError, RuntimeError):
        # home() can fail in unusual environments; skip gracefully
        pass

    try:
        roots.append(str(Path.cwd().resolve()))
    except OSError:
        pass

    # Include system temp directory: users may create project dirs in /tmp
    # and the denylist still guards sensitive system paths.
    try:
        roots.append(str(Path(tempfile.gettempdir()).resolve()))
    except OSError:
        pass

    # Deduplicate while preserving order, dropping filesystem roots: "/" (or "C:\") would admit
    # every path, and GUI-launched clients often start the server with cwd "/".
    seen: set = set()
    unique: list = []
    for r in roots:
        if os.path.dirname(r) == r:
            continue
        if r not in seen:
            seen.add(r)
            unique.append(r)

    return tuple(unique)


def _is_under(path: str, root: str) -> bool:
    """Return True if *path* is equal to or a child of *root*."""
    if path == root:
        return True
    # Special-case the filesystem root: every absolute path is under "/".
    if root == os.sep:
        return path.startswith(os.sep)
    # Ensure the root ends with a separator so /home/user doesn't match
    # /home/username.
    return path.startswith(root + os.sep)


def resolve_working_dir(working_directory: str) -> Tuple[str, Optional[ErrorResponse]]:
    """Resolve and validate the working directory.

    Strips whitespace, falls back to default_working_dir() if nothing is left, resolves
    symlinks to the canonical path, validates the directory exists, then applies
    a two-layer path check:

    1. Allowlist: the resolved path must be the session directory or sit under it when one is
       set, and otherwise sit under the user's home directory, the current working directory or
       the temp directory. This is the primary guard and is OS-agnostic (works on macOS where
       /etc → /private/etc).
    2. Denylist: sensitive system prefixes are rejected as a secondary
       safety net in case an allowed root sits inside one (a cwd of /usr/local).

    Args:
        working_directory: Caller-supplied directory (may be empty).

    Returns:
        Tuple of (effective_dir, error). If error is not None, the caller
        should return it immediately.
    """
    effective_dir = (working_directory or "").strip() or default_working_dir()

    if not os.path.isdir(effective_dir):
        return effective_dir, validation_error(
            "working_directory does not exist or is not a directory: "
            f"{quote_untrusted(effective_dir)}"
        )

    # Resolve symlinks to get the canonical path before safety checks.
    # This prevents traversal via symlinks (i.e. /tmp/link -> /etc).
    resolved = str(Path(effective_dir).resolve())

    # Allowlist checks.
    allowed_roots = _get_allowed_roots()
    if allowed_roots and not any(_is_under(resolved, root) for root in allowed_roots):
        message = (
            "working_directory resolves to a path outside allowed roots: "
            f"{quote_untrusted(resolved)}"
        )
        if _session_directory is not None:
            message += (
                f". This session reads and writes only under "
                f"{quote_untrusted(_session_directory)}. Omit working_directory, or pass that "
                f"folder or a folder under it. To work in another folder, start a new session."
            )
        return effective_dir, validation_error(message)

    # Denylist checks.
    if _blocked_prefix_of(resolved):
        return effective_dir, validation_error(
            f"working_directory resolves to a blocked system path: {quote_untrusted(resolved)}"
        )

    return resolved, None


def read_json_file(file_path: Path) -> Optional[Dict[str, Any]]:
    """Read and parse a JSON file, returning None if the file doesn't exist.

    Enforces the size limit so no caller can read an unbounded file into memory. This and
    load_json_safe, which every tool reads its local JSON files through, share one parser,
    _parse_json_object, so the size guard and the parsing rules cannot drift apart between
    two readers of the same file.

    Args:
        file_path: Full path to the JSON file.

    Returns:
        Parsed JSON content as a dict, or None if the file doesn't exist.

    Raises:
        json.JSONDecodeError: If the file contains invalid JSON.
        OSError: If the file exists but cannot be read.
        TypeError: If the top-level JSON value is not an object (dict).
        ValueError: If the file exceeds the maximum allowed size.
    """
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = _parse_json_object(f, file_path)
    except FileNotFoundError:
        return None
    return data


def _parse_json_object(f: TextIO, file_path: Path) -> Dict[str, Any]:
    """Read and parse an open JSON file under the size limit. See read_json_file for the errors."""
    # Read at most N+1 bytes: if we get more than N, the file is over the limit.
    # This is atomic (no race between size check and read) and caps memory usage.
    raw = f.read(MAX_JSON_FILE_SIZE_BYTES + 1)
    if len(raw) > MAX_JSON_FILE_SIZE_BYTES:
        raise ValueError(
            f"File {quote_untrusted(file_path.name)} exceeds the "
            f"{MAX_JSON_FILE_SIZE_BYTES} byte limit"
        )
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise TypeError(f"Expected a JSON object at top level, got {type(data).__name__}")
    return data


def load_json_safe(
    file_path: Path, filename: str
) -> Tuple[Optional[Dict[str, Any]], Optional[ErrorResponse]]:
    """Safely load a JSON file, returning data or a validation error response.

    Opens the file through open_state_file and parses it with the parser read_json_file uses,
    with standardized exception handling to eliminate duplicated try/except blocks in the
    calling tools.

    Every failure is classified as ``validation`` rather than ``unexpected``: a malformed
    or oversized file is something the agent can act on (tell the user which file is bad),
    and the same defect must not be reported differently depending on which tool happened
    to open the file.

    Args:
        file_path: Full path to the JSON file.
        filename: Display name for error messages (e.g., "context.json").

    Returns:
        A tuple of (data, error). Exactly one will be non-None:
        - (dict, None) if the file was loaded successfully.
        - (None, None) if the file does not exist.
        - (None, ErrorResponse) if an error occurred, including a file or parent directory that
          open_state_file refuses: a link, a file or directory another user owns, a file that is
          not regular, or a file with a second hard link. Narrower than ToolResponse so callers
          can read error["message"] and spread the dict without a cast. Save re-wraps this error
          to append its recovery hint.
    """
    try:
        # The file is read from the descriptor the checks ran on, not reopened by path.
        fd, refusal = open_state_file(file_path)
        if refusal is not None:
            return None, validation_error(refusal)
        if fd is None:
            return None, None
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            data = _parse_json_object(f, file_path)
        return data, None
    # Ordering matters: both JSONDecodeError and UnicodeDecodeError subclass ValueError, so
    # they must precede the bare ValueError clause (which reports the size-limit message) or
    # they would be swallowed by it and lose their specific wording.
    except json.JSONDecodeError as e:
        return None, validation_error(f"Invalid JSON in {filename}: {e}")
    except UnicodeDecodeError as e:
        return None, validation_error(f"Cannot decode {filename} as UTF-8: {e}")
    except TypeError as e:
        return None, validation_error(f"Invalid structure in {filename}: {e}")
    except ValueError as e:
        return None, validation_error(str(e))
    except OSError as e:
        return None, validation_error(f"Cannot read {filename}: {quote_untrusted(str(e))}")


# Windows: os.open() cannot open a directory.
_FSYNC_DIRECTORIES = os.name == "posix"

# Windows: os.open() fds default to text mode; O_BINARY disables CRLF translation. 0 on POSIX.
# OR it into every os.open() that creates a file.
O_BINARY = getattr(os, "O_BINARY", 0)

# POSIX: an open that fails rather than follows a symlink at the final component. Windows has no
# equivalent flag, so there link_refusal's check is the whole guard.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

# POSIX: an open of a FIFO for writing fails with ENXIO when nothing reads it, and an open for
# reading returns at once, rather than either waiting for the other end. It does not change how a
# regular file is opened, read or written. Windows has no FIFOs at a path and no such flag.
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# POSIX: an open that fails unless the path is a directory, used to hold a parent open while a file
# is created relative to it. Windows has neither the flag nor the dir_fd argument, so there the
# file is opened by path and link_refusal's check is the whole guard.
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def link_refusal(*paths: Path, action: str = "write") -> Optional[str]:
    """Say why a write must not go through any of these paths, or None when it may.

    A path that is a symbolic link or a Windows junction is refused. The agent writes inside
    .sra/ in the directory it is started in, and a cloned repository can ship .sra/, or a file in
    it, as a link to anywhere the user can write, such as a shell startup file. Following it would
    turn every logged tool call into a write the customer never approved, outside the project.
    resolve_working_dir resolves links in the working directory itself; this covers the .sra/
    layout below it.

    Args:
        *paths: The paths to check, typically a file and its parent directory. A path that does
            not exist is not a link.
        action: What would go through the path, for the message: "write", "record" or "read".

    Returns:
        A message naming the first link found, or None.
    """
    for path in paths:
        if path.is_symlink() or path.is_junction():
            return (
                f"refusing to {action} through {quote_untrusted(str(path))}: it is a symbolic "
                f"link or junction, which could point the {action} outside the project. Replace "
                f"it with a real directory or file."
            )
    return None


# Windows: replace/unlink raise PermissionError while another handle lacks FILE_SHARE_DELETE, so
# retry for ~0.9s. Empty on POSIX, where a PermissionError is a real permission error.
_SHARING_RETRY_DELAYS: Tuple[float, ...] = (
    (0.01, 0.02, 0.05, 0.1, 0.2, 0.5) if os.name == "nt" else ()
)
# ERROR_ACCESS_DENIED, which replace raises over an open target, and ERROR_SHARING_VIOLATION, which
# unlink raises.
_SHARING_WINERRORS = frozenset({5, 32})

_T = TypeVar("_T")


def retry_sharing_violation(operation: Callable[[], _T]) -> _T:
    """Run ``operation``, retrying the PermissionError a Windows sharing violation raises.

    Retried only for WinError 5 or 32. WinError 5 is also what a real ACL deny or a read-only target
    raises, and those report ~0.9s late. The last failure propagates.
    """
    for delay in _SHARING_RETRY_DELAYS:
        try:
            return operation()
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in _SHARING_WINERRORS:
                raise
            time.sleep(delay)
    return operation()


# How old a write_text_atomic temp file must be before it counts as a crashed write's leftover.
# A write takes milliseconds, so an hour cannot be a write still in progress; it only has to be long
# enough that no live writer, in this process or another, is ever swept.
_STALE_TEMP_SECONDS = 3600.0


def _sweep_stale_temps(target: Path) -> None:
    """Remove temp files a crashed write of ``target`` left behind.

    What the fixed temp name used to do for free: a write killed between creating its temp and
    renaming it -- SIGKILL, the OOM killer, power loss -- skips the except clause that would remove
    it, and with a name unique to each write the next write no longer lands on it. Without this,
    every such crash would leave an orphan in .sra/ for good.

    Bounded two ways. Only this target's temps, matched by exact shape rather than by prefix, so a
    sibling target's temps or an unrelated file are never touched. And only ones older than
    ``_STALE_TEMP_SECONDS``, so a concurrent writer's temp -- the thing unique names exist to
    protect -- is never deleted mid-write. Best-effort: a sweep that fails must not fail the write.

    Args:
        target: The file about to be written.
    """
    shape = re.compile(re.escape(target.name) + r"\.\d+\.[0-9a-f]{12}\.tmp")
    cutoff = time.time() - _STALE_TEMP_SECONDS
    try:
        entries = list(target.parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if not shape.fullmatch(entry.name):
            continue
        try:
            if entry.stat().st_mtime < cutoff:
                entry.unlink(missing_ok=True)
        except OSError:
            continue


def write_text_atomic(target: Path, text: str) -> Optional[str]:
    """Write text to a file atomically via a temp file and rename.

    Two separate guarantees, both provided here. Visibility: Path.replace() is atomic on
    POSIX, so a concurrent reader sees either fully the old content or fully the new one,
    never a partial write. Durability: the contents are fsynced before the rename and, on
    POSIX, the parent directory after it, so a power loss cannot lose the write once this
    returns. Windows offers no directory fsync, so there the rename's durability is whatever
    the filesystem gives it.

    These guarantees are per single write, not across a read-modify-write. Tool calls are
    dispatched concurrently (see sra-agent-mcp and write_new_export), so the rename is what stops
    a reader seeing a torn file and stops two writers leaving a half-written one -- but it does not
    stop a lost update: two callers that each read a file, change it, and write it back can still
    have the later write discard the earlier's change. A caller doing a read-modify-write must
    serialize the whole sequence under ``tools._context_io.sra_state_lock``; the .sra state tools
    (save_sra_context, record_findings, save_user_stories, reset_sra_state) do.

    That lock is per process, so two server processes on one working directory -- two client
    sessions -- are not serialized, and the public README tells customers the result is a lost
    update. It is only a lost update, never a torn file, because each write goes through a temp file
    of its own. The temp name used to be fixed per target, and every writer unlinked it before
    writing, so a second process could delete the first one's temp mid-write and write its own at
    the same name. The first process's rename then moved the second's half-written file into place
    and reported success for data that was gone. A name unique to this write means each rename moves
    only a complete file this call wrote and fsynced.

    The file is owner-only (at most 0o600) on POSIX whatever the umask. The temp file is created
    with that mode and then replaces the target, so an existing file with wider permissions is
    narrowed on its next write. The umask is never changed, so no concurrent writer can see a
    widened one.

    Args:
        target: Destination path to write.
        text: Full file content to write (already serialized).

    Returns:
        None on success, or an error message string describing the failure.
    """
    # Unique to this write: the target's full name, so two targets differing only in extension
    # never share a temp, then the process id and a random token, so two writers of the same
    # target -- threads or processes -- never share one either. See the docstring for the race a
    # fixed name allowed.
    tmp_path = target.with_name(f"{target.name}.{os.getpid()}.{uuid.uuid4().hex[:12]}.tmp")
    # The parent only: replace() swaps a linked target for a regular file rather than writing
    # through it, but a linked directory would receive both the temp file and the rename.
    refusal = link_refusal(target.parent)
    if refusal is not None:
        return refusal
    try:
        # Leftovers of crashed writes: the fixed-name temp earlier versions of this function wrote,
        # and this version's unique temps once they are too old to be a write in progress.
        target.with_name(target.name + ".tmp").unlink(missing_ok=True)
        _sweep_stale_temps(target)
        # O_EXCL so a name collision is an error rather than a shared file. 0o600 keeps the file
        # owner-only, and O_BINARY stops Windows translating newlines at the file-descriptor layer
        # as well as in the text wrapper.
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        retry_sharing_violation(lambda: tmp_path.replace(target))
        # Rename atomicity is not rename durability: the fsync above covers the file's
        # contents, but the directory entry the rename creates can still be unflushed.
        if _FSYNC_DIRECTORIES:
            dir_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except (OSError, UnicodeEncodeError) as e:
        # UnicodeEncodeError fires on f.write for a lone surrogate — a str that is not UTF-8
        # encodable. It is before the replace, so it too leaves the previous file intact; caught
        # here it returns an error string like any write failure rather than raising.
        # Clean up the temp file so a failed write leaves no partial artifact behind.
        tmp_path.unlink(missing_ok=True)
        return quote_untrusted(str(e))
    return None


# Bound on the collision-suffix search, matching write_new_export: a same-second retry is the
# case this exists for; hundreds means a loop, and failing beats scanning forever.
_MAX_COPY_SUFFIX = 100


def open_regular_file(path: Path, max_bytes: int) -> int:
    """Open *path* read-only without waiting, when it is a regular file of at most *max_bytes*.

    For a gate that hashes a file again after the person is asked: a FIFO or a device swapped in
    meanwhile would otherwise block the read, or a huge file would be read in full. The open does
    not wait for a writer, and the descriptor is checked before anything is read from it.

    Args:
        path: The file to open.
        max_bytes: The largest size accepted.

    Returns:
        A descriptor the caller reads and closes.

    Raises:
        FileNotFoundError: If the file does not exist.
        OSError: If it cannot be opened, is not a regular file, or is larger than *max_bytes*.
    """
    fd = os.open(path, os.O_RDONLY | O_BINARY | _O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if info.st_size > max_bytes:
            raise OSError(errno.EFBIG, f"larger than {max_bytes} bytes", str(path))
    except BaseException:
        os.close(fd)
        raise
    return fd


# How much a bounded hash reads at a time, so peak memory does not track the file's size. 1 MiB
# measured the same throughput as a whole-file read while holding memory constant.
_HASH_CHUNK_BYTES = 1024 * 1024


def sha256_bounded(handle: BinaryIO, max_bytes: int) -> str:
    """SHA-256 hex of what *handle* holds from its position, refusing more than *max_bytes*.

    Reads at most one byte past the cap, so a file that grows after it was checked, or one that a
    writer keeps appending to, is refused rather than read to its end.

    Raises:
        OSError: If the handle holds more than *max_bytes*, or a read fails.
    """
    digest = hashlib.sha256()
    total = 0
    while total <= max_bytes:
        chunk = handle.read(min(_HASH_CHUNK_BYTES, max_bytes + 1 - total))
        if not chunk:
            return digest.hexdigest()
        total += len(chunk)
        digest.update(chunk)
    raise OSError(errno.EFBIG, f"larger than {max_bytes} bytes")


def hash_regular_file(path: Path, max_bytes: int) -> Tuple[os.stat_result, str]:
    """The stat and SHA-256 of *path*, when it is a regular file of at most *max_bytes*.

    For a gate that hashes a file again after the person is asked. Opened with open_regular_file,
    so a FIFO or a device is refused without waiting, and read with sha256_bounded, so a file that
    grows past the cap after the open is refused too.

    Raises:
        FileNotFoundError: If the file does not exist.
        OSError: If it cannot be opened or read, is not a regular file, or holds more than
            *max_bytes*.
    """
    with os.fdopen(open_regular_file(path, max_bytes), "rb") as handle:
        return os.fstat(handle.fileno()), sha256_bounded(handle, max_bytes)


def copy_new(source: Path, destination: Path) -> Path:
    """Byte-for-byte copy *source* to *destination*, or the next free ``-N`` name, never clobbering.

    The byte-copy counterpart of ``export_io.write_new_export`` (same ``O_CREAT|O_EXCL`` claim, so
    the winner of a race is decided by the kernel), for preserving a file the way a backup must:
    exact bytes with no decode/re-encode (a non-UTF-8 or oversized file copies fine), and no
    overwrite -- a second copy in the same second lands on ``-2`` rather than clobbering the first.
    The copy is created owner-only (0o600), like the state file it preserves.

    Args:
        source: The file to copy.
        destination: The desired backup path.

    Returns:
        The path actually written -- ``destination`` or the lowest free ``-N`` variant.

    Raises:
        OSError: If the copy fails, the destination's directory is a link (see
            ``link_refusal``), the source is a symbolic link on POSIX, or no free name was
            available within the bound. Any partial file is removed first, so no half-written
            backup is left behind.
    """
    stem, suffix, parent = destination.stem, destination.suffix, destination.parent
    # O_EXCL already refuses a link at the destination; a linked directory would still take it.
    refusal = link_refusal(parent)
    if refusal is not None:
        raise OSError(refusal)
    for counter in range(1, _MAX_COPY_SUFFIX + 1):
        candidate = destination if counter == 1 else parent / f"{stem}-{counter}{suffix}"
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
        except FileExistsError:
            continue
        try:
            # O_NOFOLLOW: a source swapped for a link after the caller's checks is not copied.
            with (
                os.fdopen(fd, "wb") as dst,
                os.fdopen(os.open(source, os.O_RDONLY | O_BINARY | _O_NOFOLLOW), "rb") as src,
            ):
                shutil.copyfileobj(src, dst)
                dst.flush()
                os.fsync(dst.fileno())
            # Durability like write_text_atomic (not write_new_export, which is best-effort): a
            # backup protects irreplaceable state, so fsync the parent directory too -- the fsync
            # above covers the bytes, but the new file's directory entry can still be unflushed, and
            # a reset that only unlinks (no context reinit) has no other dir fsync to ride on.
            if _FSYNC_DIRECTORIES:
                dir_fd = os.open(candidate.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except BaseException:
            # Match write_new_export: a cleanup failure must not replace the real error.
            try:
                candidate.unlink(missing_ok=True)
            except OSError:  # pragma: no cover - cleanup-of-cleanup; the original error must win
                pass
            raise
        return candidate
    # Mirror write_new_export's exhaustion signal; FileExistsError is an OSError, so callers
    # catching OSError still handle it.
    raise FileExistsError(f"No free backup name for {destination.name} after {_MAX_COPY_SUFFIX}")


# Serializes appends across all targets in this process.
_APPEND_LOCK = threading.Lock()

# Whether the POSIX owner and descriptor checks apply. Windows has no owner/group/other modes, and
# no os.getuid even where os.fchmod exists (3.13+), so there the owner and hard-link refusals in
# state_dir_refusal, state_file_refusal, state_fd_refusal, open_state_file and append_jsonl_line,
# and the narrowing in narrow_dir_to_owner and append_jsonl_line, are off, as is any check a caller
# adds on a state file descriptor.
POSIX_CHECKS_APPLY = os.name == "posix"

# Files and directories whose mode could not be narrowed, so the warning is logged once per path
# rather than on every call. Threads that race on the same path may each log it once.
_NARROW_WARNED: Set[Path] = set()


def _narrow_to_owner(fd: int, target: Path) -> None:
    """Narrow an open file to 0o600 if group or other bits are set.

    The create mode applies only to a new file, so an existing one is narrowed here. The caller has
    already refused a file the current user does not own. A failure is logged once per file, not
    raised, so a mount whose modes cannot change still gets the line.

    Args:
        fd: The open file descriptor.
        target: The file's path, for the log message.
    """
    try:
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o600)
    except OSError as exc:
        _warn_not_narrowed(target, exc)


def _not_a_regular_file(path: Path, *, action: str = "write") -> str:
    """The refusal for a state file path that is not a regular file, such as a FIFO or a device."""
    return (
        f"refusing to {_verb(action)} {quote_untrusted(str(path))}: it is not a regular file. "
        f"Remove it."
    )


def _verb(action: str) -> str:
    """The words before the path in a refusal: "write to" for a write, "read" for a read, and
    "record this retrieval in" for retrieve_knowledge's append to the activity log."""
    return {"write": "write to", "record": "record this retrieval in"}.get(action, action)


def _ownership_refusal(
    path: Path, info: os.stat_result, *, regular_file: bool, action: str = "write"
) -> Optional[str]:
    """Say why the agent must not use *path*, or None when the current user owns it.

    Refuses a file or directory another user owns. A file must also be regular and have exactly
    one hard link, since O_NOFOLLOW does not stop hard links.

    Args:
        path: The file or directory, for the message.
        info: Its stat, from fstat on the open file or the open directory.
        regular_file: Whether *path* must be a regular file.
        action: "write", "record" or "read", for the message.

    Returns:
        A message naming *path*, or None.
    """
    if regular_file and not stat.S_ISREG(info.st_mode):
        return _not_a_regular_file(path, action=action)
    reading = action == "read"
    if info.st_uid != os.getuid():
        kind = "a regular file" if regular_file else "a directory"
        exposure = "write what is read" if reading else "read or change what is written"
        return (
            f"refusing to {_verb(action)} {quote_untrusted(str(path))}: it is {kind} owned by uid "
            f"{info.st_uid}, not by the current user (uid {os.getuid()}), so that user could "
            f"{exposure} there. Either run as uid {info.st_uid}, or have its owner or an "
            "administrator give it to you, or remove it. A server in a container often runs as a "
            "different user from the one that owns the project."
        )
    if regular_file and info.st_nlink != 1:
        consequence = (
            "whoever can change that name changes what is read"
            if reading
            else "writing here would write there too"
        )
        return (
            f"refusing to {_verb(action)} {quote_untrusted(str(path))}: it has {info.st_nlink} "
            f"hard links, so the same file has another name and {consequence}. Remove it."
        )
    return None


def state_dir_refusal(directory: Path, *, action: str = "write") -> Optional[str]:
    """Say why the agent must not use *directory* for its state, or None.

    Refuses a directory reached through a link and a directory another user owns, for readers and
    writers of ``.sra/`` alike. The directory is opened and checked by descriptor, which is closed
    before this returns, so the result describes the directory at the time of the check.

    Args:
        directory: The directory to check. It need not exist, which is not a refusal.
        action: "write", "record" or "read", for the message.

    Returns:
        A message naming *directory*, or None.
    """
    refusal = link_refusal(directory, action=action)
    if refusal is not None or not POSIX_CHECKS_APPLY:
        return refusal
    try:
        fd = os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except FileNotFoundError:
        # Nothing there yet. The caller creates it, and owns what it creates.
        return None
    except OSError as exc:
        return (
            f"refusing to {_verb(action)} {quote_untrusted(str(directory))}: "
            f"{quote_untrusted(str(exc))}"
        )
    try:
        return _ownership_refusal(directory, os.fstat(fd), regular_file=False, action=action)
    finally:
        os.close(fd)


def state_file_refusal(path: Path, *, action: str = "write") -> Optional[str]:
    """Say why the agent must not use *path* as one of its state files, or None.

    The file counterpart to state_dir_refusal, and the two together are the whole rule: not reached
    through a link, owned by the current user, and not a second name for some other file. A file
    that is not there yet is not a refusal, since the caller creates it and owns what it creates.

    Args:
        path: The file to check.
        action: "write", "record" or "read", for the message.

    Returns:
        A message naming *path*, or None.
    """
    refusal = link_refusal(path, action=action)
    if refusal is not None or not POSIX_CHECKS_APPLY:
        return refusal
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    except FileNotFoundError:
        return None
    except PermissionError:
        # Not readable by this user. The caller's own open reports the denial.
        return None
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            return _not_a_regular_file(path, action=action)
        return (
            f"refusing to {_verb(action)} {quote_untrusted(str(path))}: {quote_untrusted(str(exc))}"
        )
    try:
        return _ownership_refusal(path, os.fstat(fd), regular_file=True, action=action)
    finally:
        os.close(fd)


def open_state_file(path: Path) -> Tuple[Optional[int], Optional[str]]:
    """Open one of the agent's state files for reading, after the checks state_file_refusal makes.

    Opens the file relative to a checked parent descriptor and checks the file descriptor before
    returning it. On Windows, which has neither the flags nor ``dir_fd``, the link check is the
    whole guard, as it is for append_jsonl_line.

    Args:
        path: The file to open.

    Returns:
        ``(fd, None)`` with *fd* open read-only, which the caller closes. ``(None, None)`` when the
        file or its directory does not exist. ``(None, message)`` when a check refuses it.

    Raises:
        PermissionError: If this user cannot open the file, so the caller reports the denial as it
            reports any other read failure.
    """
    refusal = link_refusal(path.parent, path, action="read")
    if refusal is not None:
        return None, refusal
    if not POSIX_CHECKS_APPLY:
        try:
            return os.open(path, os.O_RDONLY | O_BINARY), None
        except FileNotFoundError:
            return None, None
    try:
        parent_fd = os.open(path.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, (
            f"refusing to read {quote_untrusted(str(path.parent))}: {quote_untrusted(str(exc))}"
        )
    try:
        refusal = _ownership_refusal(
            path.parent, os.fstat(parent_fd), regular_file=False, action="read"
        )
        if refusal is not None:
            return None, refusal
        try:
            fd = os.open(path.name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=parent_fd)
        except FileNotFoundError:
            return None, None
        except PermissionError:
            raise
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                return None, _not_a_regular_file(path, action="read")
            return None, (
                f"refusing to read {quote_untrusted(str(path))}: {quote_untrusted(str(exc))}"
            )
    finally:
        os.close(parent_fd)
    try:
        refusal = _ownership_refusal(path, os.fstat(fd), regular_file=True, action="read")
    except BaseException:
        os.close(fd)
        raise
    if refusal is not None:
        os.close(fd)
        return None, refusal
    return fd, None


def no_follow_opener(path: str, flags: int) -> int:
    """An ``opener`` for open() that refuses a link at *path* and does not block on a FIFO."""
    return os.open(path, flags | _O_NOFOLLOW | _O_NONBLOCK)


def state_fd_refusal(path: Path, fd: int, *, action: str = "write") -> Optional[str]:
    """Run state_file_refusal's owner, regular-file and hard-link checks on the open file *fd*.

    Off on Windows, like state_file_refusal.

    Args:
        path: The file's path, for the message.
        fd: The open file descriptor.
        action: "write", "record" or "read", for the message.

    Returns:
        A message naming *path*, or None.
    """
    if not POSIX_CHECKS_APPLY:
        return None
    return _ownership_refusal(path, os.fstat(fd), regular_file=True, action=action)


def narrow_dir_to_owner(directory: Path) -> None:
    """Clear the group and other bits of a directory the current user owns.

    Other users then cannot reach the files inside. Works through an O_NOFOLLOW descriptor, so a
    swapped-in link is refused. Best-effort: a failure is logged once. Only the group and other
    bits are cleared, so a read-only directory stays read-only.

    Args:
        directory: The directory to narrow.
    """
    if not POSIX_CHECKS_APPLY:
        return
    try:
        fd = os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        _warn_not_narrowed(directory, exc)
        return
    try:
        _narrow_dir_fd(fd, directory)
    finally:
        os.close(fd)


def _narrow_dir_fd(fd: int, directory: Path) -> None:
    """Clear the group and other bits of the open directory *fd* when the current user owns it.

    A failure is logged once per directory, not raised.

    Args:
        fd: A descriptor for the directory.
        directory: The directory's path, for the log message.
    """
    try:
        info = os.fstat(fd)
        if info.st_mode & 0o077 and info.st_uid == os.getuid():
            os.fchmod(fd, stat.S_IMODE(info.st_mode) & ~0o077)
    except OSError as exc:
        _warn_not_narrowed(directory, exc)


def _warn_not_narrowed(path: Path, exc: OSError) -> None:
    """Log, once per path, that *path* could not be narrowed to owner-only."""
    if path not in _NARROW_WARNED:
        _NARROW_WARNED.add(path)
        logger.warning("Could not narrow %s to owner-only: %s", path, exc)


def append_jsonl_line(target: Path, record: Dict[str, Any]) -> Optional[str]:
    """Append one JSON object as a line to a JSONL file, creating parent dirs if needed.

    The append-only counterpart to write_text_atomic: an audit trail must keep prior entries, so
    this appends rather than replacing the file. An assessment fans out over accounts and regions,
    so up to MAX_ACCOUNT_WORKERS * MAX_REGION_WORKERS gathers can append at once; _APPEND_LOCK
    serializes them. Windows emulates O_APPEND as a seek to EOF then a write, locked per fd, so
    without it two calls (two fds) can write at the same offset and one record overwrites the other.
    Across processes, POSIX O_APPEND still lands each write at EOF and Windows does not; that is
    out of scope, as for the in-process sra_state_lock.

    Each line goes out as one os.write on a raw fd, and the return value is checked: a short write
    leaves a truncated record no JSONL consumer can parse. It is reported, not retried, because the
    remainder would be a second write that another process's append may already have passed.

    On POSIX the file is kept owner-only (0o600), since these logs, such as the activity log, hold
    tool inputs and results. A new file is created that way, and an existing one with any group or
    other permission bits is narrowed to it on the next append. The parent directory's group and
    other bits are cleared the same way. If a mode cannot be changed, a warning is logged once per
    path and the line is still written. Of the directories mkdir creates, only the last, the
    file's own parent, is created 0o700, and any missing above it get the default mode. The write is
    refused when the parent directory, or the file once opened, is not owned by the current user,
    or the file is not a regular file or has more than one hard link.

    The record size bound belongs to the caller (``tools._activity_sink._INPUTS_CAP``). Not
    guaranteed on NFS/FUSE, which is out of scope for a local project directory. Files written here
    grow unbounded; there is no rotation or retention yet.

    Path-agnostic like the rest of this module: the caller owns both the location (which JSONL
    file) and the record's schema (which keys, including any timestamp). Returns an error string
    rather than raising, matching write_text_atomic so callers branch on a value uniformly.

    Args:
        target: Destination JSONL file to append to.
        record: One JSON-serializable object to write as a line.

    Returns:
        None on success, or an error message string describing the OS failure, a partial write, or
        a refusal to write through a symbolic link or junction (see ``link_refusal``), into a
        file or directory another user owns, or into a path that is not a regular file or has
        more than one hard link.
    """
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Checked after mkdir, which succeeds on a linked directory that already exists.
        refusal = link_refusal(target.parent, target)
        if refusal is not None:
            return refusal
        line = (json.dumps(record) + "\n").encode("utf-8")
        # Single os.write on a raw fd so a line is not split across syscalls.
        with _APPEND_LOCK:
            # O_NONBLOCK: a FIFO at the path with no reader fails here with ENXIO, rather than
            # blocking this append and every later one waiting on the lock, and is refused like any
            # other file that is not regular. A FIFO with a reader opens, and the regular-file
            # check below refuses it.
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY | _O_NOFOLLOW | _O_NONBLOCK
            # The parent is opened once and the file is created relative to that descriptor, so the
            # directory checked and narrowed is the directory written into, even if the parent's
            # path is swapped for a link after the check.
            parent_fd = -1
            try:
                if POSIX_CHECKS_APPLY:
                    parent_fd = os.open(target.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
                    refusal = _ownership_refusal(
                        target.parent, os.fstat(parent_fd), regular_file=False
                    )
                    if refusal is not None:
                        return refusal
                    _narrow_dir_fd(parent_fd, target.parent)
                try:
                    fd = (
                        os.open(target.name, flags, 0o600, dir_fd=parent_fd)
                        if parent_fd >= 0
                        else os.open(target, flags, 0o600)
                    )
                except OSError as e:
                    # ENXIO: a FIFO with no reader. EISDIR: a directory at the path.
                    if e.errno in (errno.ENXIO, errno.EISDIR):
                        return _not_a_regular_file(target)
                    raise
                try:
                    if POSIX_CHECKS_APPLY:
                        # The open file, not the path: what was opened is what would be written.
                        refusal = _ownership_refusal(target, os.fstat(fd), regular_file=True)
                        if refusal is not None:
                            return refusal
                        _narrow_to_owner(fd, target)
                    written = os.write(fd, line)
                finally:
                    os.close(fd)
            finally:
                if parent_fd >= 0:
                    os.close(parent_fd)
        if written != len(line):
            # The whole premise checked rather than trusted. Reported and not retried: the
            # remainder would be a second write, which a concurrent appender may already have
            # written past, so finishing the line is how the interleaving happens rather than how
            # it is avoided. What is on disk is a truncated record, which is why the message says
            # so -- a caller told "wrote 40 of 300" knows the log has a line to discard, where a
            # silent success would leave an unparseable line nobody is looking for.
            return (
                f"partial write appending to {quote_untrusted(str(target))}: wrote {written} of "
                f"{len(line)} bytes, so the file now holds a truncated record"
            )
    except OSError as e:
        return quote_untrusted(str(e))
    return None
