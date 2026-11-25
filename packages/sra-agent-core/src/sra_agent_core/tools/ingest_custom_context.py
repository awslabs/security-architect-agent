# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Upload selected custom-context files to the SRA Knowledge Base and trigger ingestion.

Closes the loop the customer cannot close by hand: a file placed in ``.sra/custom-context/``
is uploaded to the customer's own SRA content bucket under the ``content/custom/`` prefix (the
one the Bedrock data source indexes) and a ``StartIngestionJob`` re-indexes the KB so the new
document is retrievable during recommendation generation.

The design decisions this tool makes — key format, data-source resolution, partial-failure and
idempotency semantics — are recorded where each is implemented below.

Configuration is environment-first: the destination bucket and the data source are read only from
``SRA_CONTENT_BUCKET`` and ``SRA_KB_DATA_SOURCE_ID`` and are never parameters, so an LLM acting on
content it read cannot redirect uploads out of the customer's account or point the ingestion job
at another data source. The KB id is ``SRA_KNOWLEDGE_BASE_ID`` when that is set, and an argument
naming another is refused; the argument is used only when the env var is unset. The region takes
an arg with an env fallback.

Activity logging is the agent's job, not this tool's: the custom-context steering has the agent
call ``log_activity`` with ``ingestion_start``/``ingestion_complete`` around this call.
"""

import errno
import hashlib
import io
import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple

from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError
from strands import tool

from sra_agent_core.helpers import (
    KB_REGION_REQUIRED_MSG,
    KNOWLEDGE_BASE_ID_ENV,
    ErrorType,
    ToolResponse,
    configured_resource,
    error_type_of,
    local_io,
    narrow_dir_to_owner,
    no_follow_opener,
    require_confirmation,
    require_kb_guardrail,
    resolve_kb_region,
    resolve_working_dir,
    safe_call,
    sanitized_error,
    sanitized_message,
    state_fd_refusal,
    success_response,
    validation_error,
)
from sra_agent_core.helpers.local_io import hash_regular_file
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._context_io import (
    CUSTOM_CONTENT_PREFIX,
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
from sra_agent_core.tools.findings._identity import caller_account_id

logger = logging.getLogger(__name__)

# Scope constants and predicates are defined once in _context_io and shared with the listing tools,
# so the two halves cannot disagree on scope (see there).

# Terminal ingestion-job statuses. A fresh StartIngestionJob is async (STARTING/IN_PROGRESS), so a
# terminal status means Bedrock replayed a prior job via clientToken idempotency — see
# _interpret_ingestion, which special-cases COMPLETE.
_COMPLETE_STATUS = "COMPLETE"
_TERMINAL_INGESTION_STATUSES = frozenset({_COMPLETE_STATUS, "FAILED", "STOPPED"})

# Statuses a freshly started job reports while running; only these justify triggered=True. Anything
# else is surfaced as an error rather than assumed running (see _classify_fresh_start).
_RUNNING_INGESTION_STATUSES = frozenset({"STARTING", "IN_PROGRESS"})

# Upload tuning for client.upload_fileobj: boto3 switches to multipart above the threshold. The
# buffer that is uploaded holds at most MAX_CONTEXT_FILE_BYTES, which is below it, so each upload is
# one PutObject, and s3transfer sends its body from the seekable buffer without a second copy. The
# threshold and 8 MiB parts follow AWS multipart best practice
# https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html.
_MULTIPART_THRESHOLD_BYTES = 100 * 1024 * 1024  # 100 MiB
_MULTIPART_CHUNK_BYTES = 8 * 1024 * 1024  # 8 MiB parts
_UPLOAD_TRANSFER_CONFIG = TransferConfig(
    multipart_threshold=_MULTIPART_THRESHOLD_BYTES,
    multipart_chunksize=_MULTIPART_CHUNK_BYTES,
    max_concurrency=4,
)
# The stat errors that mean there is no file at the path, so it is rejected as not a file rather
# than as unreadable: missing, a non-directory in the middle of the path, or a bad descriptor.
# Windows adds a drive that is not ready (WinError 21) and an invalid name (WinError 123). ELOOP is
# not one of them: a symlink cycle is rejected as unreadable, as is any other error (EACCES).
_MISSING_PATH_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EBADF})
_WINERROR_MISSING_PATH = frozenset({21, 123})


def _read_bounded(handle: BinaryIO, size: int) -> bytes:
    """Everything the handle holds from its position, refused past the *size* it was checked at.

    The bytes that are hashed and then sent are these, read once, so a file written in place
    between the approval and the upload cannot put other bytes into the knowledge base than the
    ones that were hashed: the digest of this buffer is compared with the approved one before
    anything is sent. The file is held in memory while it is uploaded, one file at a time, and the
    read fills one buffer of that size, so the peak is the file's own size.

    Args:
        handle: An open binary handle, positioned at the start. The caller owns the ``open()`` (and
            its ``try``) so an OSError stays attributable to one file.
        size: The file's size from ``fstat`` on the handle, at most MAX_CONTEXT_FILE_BYTES.

    Returns:
        The file's bytes.

    Raises:
        OSError: If a read fails, or the file holds more than *size* bytes, as one that grew after
            it was checked does. Reads at most one byte past *size*.
    """
    body = handle.read(size + 1)
    if len(body) > size:
        raise OSError(errno.EFBIG, f"larger than the {size} bytes it was checked at")
    return body


class _KeepOpen:
    """Reads and seeks a handle but ignores close().

    s3transfer closes the file object it uploads, on success and on failure. The handle must stay
    open afterwards for safe_call's retry, so the upload gets this view of it and its owner closes
    the real buffer.
    """

    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle

    def read(self, size: int = -1) -> bytes:
        return self._handle.read(size)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._handle.seek(offset, whence)

    def tell(self) -> int:
        return self._handle.tell()

    def close(self) -> None:
        """Leave the underlying handle open."""


def _rejection_reason(
    resolved: Path, custom_dir: Path, info: Optional[os.stat_result]
) -> Optional[str]:
    """Return why a resolved path cannot be ingested, or None if it is eligible.

    Only decides *which* rejection reason applies; ``_validate_paths`` turns it into the report
    entry. Ordered most-specific first: sandbox escape, then directory (before the generic
    not-a-file text), then the type allowlist, then the size limit.

    The type and size checks read the one ``stat`` snapshot ``_validate_paths`` took, so they
    cannot disagree about the same file.

    Args:
        resolved: The already-resolved candidate path (symlinks collapsed).
        custom_dir: The resolved sandbox the path must sit inside.
        info: ``resolved``'s stat result, or None when it does not exist or is outside the
            sandbox (not stat'ed).

    Returns:
        A human-readable rejection reason, or None when the path is an ingestable file.
    """
    # Shared with the listing tool via is_within_sandbox so the two cannot diverge; both sides are
    # already resolved, which is what makes this reject a symlink whose target escapes the sandbox.
    if not is_within_sandbox(resolved, custom_dir):
        return (
            f"path is outside the {CUSTOM_CONTEXT_DIR} sandbox; only files under "
            f".sra/{CUSTOM_CONTEXT_DIR}/ may be ingested"
        )
    # A directory gets its own reason (vs. the generic not-a-file text below) so a caller who
    # passed the sandbox itself, or a subfolder, is told why.
    if info is not None and stat.S_ISDIR(info.st_mode):
        return "path is a directory, not a file"
    if info is None or not stat.S_ISREG(info.st_mode):
        return "file does not exist or is not a regular file"
    # Wording via unsupported_type_reason, shared with the lister so the two cannot word it — or
    # list the supported types — differently.
    if resolved.suffix.lower() not in SUPPORTED_CONTEXT_EXTENSIONS:
        return unsupported_type_reason(resolved)
    if info.st_size > MAX_CONTEXT_FILE_BYTES:
        return oversize_reason(info.st_size)
    return None


def _validate_paths(
    files: List[str], custom_dir: Path
) -> Tuple[List[Tuple[str, Path, Tuple[int, int]]], List[Dict[str, str]]]:
    """Split requested paths into those inside the sandbox and per-file rejections.

    Relative paths resolve against ``custom_dir`` (so a name from ``list_custom_context_files``
    resolves back regardless of the process CWD); absolute paths are used as given. Each is then
    resolved (symlinks included) and kept only if it is a regular file inside the sandbox that
    staged_file_refusal accepts. An escape, a miss, a directory, a file another user owns or
    with a second hard link, or an unreadable/malformed path (permission denied, name too
    long, embedded NUL) becomes a rejection rather than aborting the batch. Duplicates are
    collapsed on the resolved path, so ``files=[p, p]`` matches ``files=[p]`` on both counts and
    on the idempotency token.

    Args:
        files: The caller-supplied list of file paths.
        custom_dir: The resolved ``.sra/custom-context/`` sandbox paths sit under and resolve
            against.

    Returns:
        An ``(accepted, rejected)`` pair, distinct on resolved path. ``accepted`` are
        ``(raw_entry, resolved, (st_dev, st_ino))`` tuples — the raw entry is carried so the
        per-file upload result and any upload failure both report under the same caller string as
        a validation rejection, and the device and inode of the file that was checked so the
        uploader can refuse a different file at the path.
        ``rejected`` are ``{"file", "status", "error"}`` dicts whose ``file`` is always the
        caller's raw entry, so the whole list speaks one convention.
    """
    accepted: List[Tuple[str, Path, Tuple[int, int]]] = []
    rejected: List[Dict[str, str]] = []
    seen: Set[Path] = set()
    for raw in files:
        entry = str(raw)
        try:
            # Anchor relative paths to the sandbox, not the process CWD (an absolute entry is used
            # as-is); resolve() then collapses symlinks for the sandbox check.
            resolved = (custom_dir / entry).resolve()
            # Dedup on the resolved path so a path named twice is processed once — files=[p, p]
            # must match files=[p] on both counts and on the idempotency token.
            if resolved in seen:
                continue
            seen.add(resolved)
            # Stat only a path inside the sandbox, so one outside it is rejected for that and its
            # permissions are never probed. 3.13+ resolve() returns a cycle's path unresolved
            # instead of raising, and stat() raises for it (ELOOP on POSIX, WinError 1921 on
            # Windows); that, like any error outside _MISSING_PATH_ERRNOS, is rejected below as
            # unreadable.
            info: Optional[os.stat_result] = None
            if is_within_sandbox(resolved, custom_dir):
                try:
                    info = resolved.stat()
                except OSError as exc:
                    if exc.errno not in _MISSING_PATH_ERRNOS and (
                        getattr(exc, "winerror", None) not in _WINERROR_MISSING_PATH
                    ):
                        raise
            reason = _rejection_reason(resolved, custom_dir, info) or staged_file_refusal(resolved)
        # RuntimeError belongs here: resolve() raises it, not an OSError, on a symlink cycle, and
        # one such link would otherwise abort the batch. The lister guards the same call the same
        # way.
        except (OSError, ValueError, RuntimeError) as exc:
            rejected.append(
                {"file": entry, "status": "rejected", "error": unreadable_path_reason(exc)}
            )
            continue
        if reason is not None or info is None:
            # Report the caller's raw entry (not str(resolved)) so the agent can correlate by exact
            # match; the upload results below do the same. A path that was not stat'ed is refused
            # by _rejection_reason, so the second wording is only a guard for the type.
            error = reason or "file does not exist or is not a regular file"
            rejected.append({"file": entry, "status": "rejected", "error": error})
            continue
        accepted.append((entry, resolved, (info.st_dev, info.st_ino)))
    return accepted, rejected


def _ingestion_outcome(**overrides: Any) -> Dict[str, Any]:
    """Build an ingestion-outcome dict with the full key set, overriding only what differs.

    The outcomes otherwise carry disjoint keys, which would force the steering to ``.get``-guard
    every field. Emitting the whole set with False/None/"" defaults lets it read any field
    unconditionally, whichever outcome occurred.

    Args:
        overrides: Keys to set for this specific outcome; the rest take their defaults.

    Returns:
        A dict carrying every outcome key, with ``overrides`` applied on top of the defaults.
    """
    outcome: Dict[str, Any] = {
        "triggered": False,
        "already_in_progress": False,
        "reused_prior_job": False,
        "error": None,
        "error_type": None,
        "detail": None,
        "ingestion_job_id": "",
        "status": "",
    }
    outcome.update(overrides)
    return outcome


def _start_ingestion_job(
    region: str, kb_id: str, ds_id: str, client_token: str = ""
) -> ToolResponse:
    """Call StartIngestionJob over the data source that indexes the custom prefix.

    ConflictException is reported as ``{"already_in_progress": True}``: Bedrock permits one job
    per KB at a time, and the concurrent job will index our uploads. Every other ClientError
    propagates to safe_call, which classifies it once botocore's retries are spent.

    Args:
        region: The KB region.
        kb_id: Knowledge base id.
        ds_id: Data source id to ingest.
        client_token: Idempotency token. An empty string omits the parameter, so Bedrock always
            starts a *new* job instead of replaying a prior one — used on the failure-recovery
            path where replaying the failed job is exactly what must be avoided.

    Returns:
        A ``safe_call`` result whose success data is either ``{"already_in_progress": True}`` or
        ``{"ingestion_job_id", "status"}``.
    """

    def _ingest(client: Any) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {"knowledgeBaseId": kb_id, "dataSourceId": ds_id}
        if client_token:
            kwargs["clientToken"] = client_token
        try:
            response = client.start_ingestion_job(**kwargs)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConflictException":
                return {"already_in_progress": True}
            raise
        job = response.get("ingestionJob", {})
        return {
            "ingestion_job_id": job.get("ingestionJobId", ""),
            "status": job.get("status", ""),
        }

    return safe_call("bedrock-agent", region, "start_ingestion_job", _ingest)


def _classify_fresh_start(
    result: ToolResponse, *, reused_prior_job: bool = False, prior_status: str = ""
) -> Dict[str, Any]:
    """Shape a StartIngestionJob call meant to start a NEW job into a uniform outcome.

    Shared by the initial token-carrying call and the token-less recovery call so the two cannot
    diverge. On a genuinely new job a terminal (or unrecognized) status is unexpected — the call
    succeeded but the job is not running — so it is surfaced as an error rather than treated as a
    started re-index; only _RUNNING_INGESTION_STATUSES yields triggered=True.

    Args:
        result: The safe_call result to classify.
        reused_prior_job: True when classifying the token-less recovery retry, so the outcome
            records that a prior attempt for this content existed.
        prior_status: The terminal status of that prior attempt (FAILED/STOPPED). Woven into the
            detail/error text when set; empty on the initial call.

    Returns:
        A uniform ingestion-outcome dict (see ``_ingestion_outcome``).
    """
    # Prefix that names the prior failure on the recovery path; empty on the initial call, so the
    # same branches produce the plain first-attempt wording without a separate code path.
    prior = (
        f"the prior job for this content had terminated with status {prior_status}; "
        if prior_status
        else ""
    )
    if result["status"] != "success":
        # botocore has already retried throttling / transient 5xx, so this is terminal. Carry its
        # classification through so the agent can tell "retry later" from "fix config", and surface
        # a summary keyed by that classification rather than safe_call's raw message (which can
        # embed the endpoint URL or caller/resource ARNs and is already logged in full server-side).
        error_type = error_type_of(result)
        summary = sanitized_message(result)
        return _ingestion_outcome(
            reused_prior_job=reused_prior_job,
            error=(
                f"{prior}a retry to start a fresh re-index failed: {summary}" if prior else summary
            ),
            error_type=error_type,
        )

    data = result["data"]
    if data.get("already_in_progress"):
        # Not a failure: a job is already re-indexing the KB and will include these uploads.
        return _ingestion_outcome(
            already_in_progress=True,
            reused_prior_job=reused_prior_job,
            detail=(
                f"{prior}a KB ingestion job is already in progress; the uploaded files will be "
                "picked up by the current or next ingestion job"
            ),
        )

    # Bedrock's ingestion-job lifecycle status (distinct from result["status"] above, which is the
    # safe_call/ToolResponse envelope discriminator).
    status = data.get("status", "")
    if status not in _RUNNING_INGESTION_STATUSES:
        # A started job that isn't running did not actually run, so surface it as an error rather
        # than claim a re-index is in flight. A terminal status ended immediately; anything outside
        # both the running and terminal sets is unrecognized — most likely one Bedrock added after
        # these sets were written — so log that case so the drift is noticed, not mis-reported.
        if status in _TERMINAL_INGESTION_STATUSES:
            detail_phrase = f"itself reported status {status}"
        else:
            logger.warning(
                "Unrecognized ingestion job status %r; treating as not triggered", status
            )
            detail_phrase = f"reported an unrecognized status {status}"
        error = f"{prior}a fresh ingestion job was started but {detail_phrase} rather than running"
        return _ingestion_outcome(
            reused_prior_job=reused_prior_job,
            error=error,
            error_type=ErrorType.UNEXPECTED.value,
            ingestion_job_id=data.get("ingestion_job_id", ""),
            status=status,
        )

    return _ingestion_outcome(
        triggered=True,
        reused_prior_job=reused_prior_job,
        detail=(
            f"{prior}a fresh ingestion job was started to re-index the uploaded content"
            if prior
            else None
        ),
        ingestion_job_id=data.get("ingestion_job_id", ""),
        status=status,
    )


def _interpret_ingestion(
    ingest_result: ToolResponse, region: str, kb_id: str, ds_id: str
) -> Dict[str, Any]:
    """Turn the token-carrying StartIngestionJob result into the uniform ingestion outcome.

    StartIngestionJob is async, so a job it actually started is STARTING/IN_PROGRESS. A terminal
    status in the response means Bedrock replayed a *prior* job via clientToken idempotency (an
    identical batch — same keys and bytes — staged against the same knowledge base and data source
    reproduces this batch's token) rather than starting a new one. Only the two reuse cases are
    token-specific and handled here:

    - COMPLETE: the identical batch was already indexed by that prior job — benign, "done".
    - FAILED / STOPPED: the prior job never indexed the content and, because the request was
      replayed, no new job ran. Retry once *without* the token so Bedrock starts a genuinely new
      job instead of replaying the failed one — re-running unchanged content after a failure then
      actually re-indexes it. The retry is bounded to one attempt.

    Every other outcome (call error, already-in-progress, freshly started) is identical to a fresh
    start, so it is delegated to ``_classify_fresh_start`` rather than re-shaped here.

    Args:
        ingest_result: The safe_call result from the token-carrying StartIngestionJob call.
        region: KB region, used for the token-less recovery call on the failure path.
        kb_id: Knowledge base id, used for the recovery call.
        ds_id: Data source id, used for the recovery call.

    Returns:
        A uniform ingestion-outcome dict (see ``_ingestion_outcome``).
    """
    if ingest_result["status"] == "success":
        data = ingest_result["data"]
        status = data.get("status", "")
        if status == _COMPLETE_STATUS:
            # Benign reuse: the identical batch was already indexed by that prior job.
            return _ingestion_outcome(
                reused_prior_job=True,
                detail=(
                    "an identical batch was already submitted; Bedrock returned the prior "
                    f"ingestion job (status {status}) via clientToken idempotency rather than "
                    "starting a new one"
                ),
                ingestion_job_id=data.get("ingestion_job_id", ""),
                status=status,
            )
        if status in _TERMINAL_INGESTION_STATUSES:
            # FAILED / STOPPED reuse: force a genuinely new job (no client_token → not replayed),
            # then classify it exactly like any fresh start, tagged with the prior failure.
            retry = _start_ingestion_job(region, kb_id, ds_id)
            return _classify_fresh_start(retry, reused_prior_job=True, prior_status=status)

    # Call error / already-in-progress / freshly started: identical to a fresh start.
    return _classify_fresh_start(ingest_result)


def retention_disclosure(bucket: str) -> str:
    """The dry run's statement of what happens to a document after ingestion.

    Args:
        bucket: The content bucket the documents are written to.

    Returns:
        The retention text, naming ``s3://<bucket>/content/custom/`` as where removal happens.
    """
    # Retrieval is not filtered by session or working directory, and no tool in this package
    # deletes from the bucket.
    return (
        "Once ingested, each of these documents is retrievable in every later session that uses "
        "this Knowledge Base, including other people's, from any working directory, and the "
        "passages retrieved from it are returned to the model of whichever client retrieves them. "
        "No tool removes an ingested document. To remove one, the customer deletes its object from "
        f"s3://{bucket}/{CUSTOM_CONTENT_PREFIX} with their own credentials and starts an ingestion "
        "job on the data source; this tool cannot, because it starts a job only after uploading. "
        "The bucket is versioned, so earlier versions of the object stay in it until they are "
        "removed."
    )


def _file_state(path: Path) -> Tuple[str, int, int, str]:
    """A file's path, size, modification time and SHA-256, or -1s and "" when it cannot be read.

    The hash is what catches an edit that keeps the size and restores the modification time. The
    modification time is kept too, so a file touched during the ask is refused as changed. A file
    that is not a regular file, or holds more than MAX_CONTEXT_FILE_BYTES, including one that grows
    past it while it is read, counts as unreadable, so a FIFO swapped in during the ask is never
    read and a growing file is never read past the cap.
    """
    try:
        info, digest = hash_regular_file(path, MAX_CONTEXT_FILE_BYTES)
    except OSError:
        return (str(path), -1, -1, "")
    return (str(path), info.st_size, info.st_mtime_ns, digest)


@tool
def ingest_custom_context(
    files: List[str],
    working_directory: str = "",
    knowledge_base_id: str = "",
    region: str = "",
    force_reindex: bool = False,
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Upload selected ``.sra/custom-context/`` files to the SRA KB and trigger ingestion.

    Uploads each requested file to the customer's SRA content bucket under the
    ``content/custom/`` prefix, then triggers a Bedrock Knowledge Base ingestion job so the new
    documents become retrievable. Only files inside ``.sra/custom-context/`` are eligible; any
    path outside it is rejected and never uploaded.

    Uploads nothing unless ``customer_confirmed`` is True. This is the one write that leaves the
    customer's machine, so the confirmation is carried by this parameter rather than by steering
    a client may never deliver: called without approval it uploads nothing, starts no ingestion
    job, and returns the file count and the destination for you to put to the customer. Call
    ``list_custom_context_files`` first — it names what will be uploaded, so one confirmation
    covers the batch rather than one per file. A new dry run of this tool replaces its earlier one,
    so put every file in one call; when a forced re-index is approved too, make that one call with
    force_reindex=true.

    A per-file upload failure does not abort the batch: every file is attempted and reported,
    and ingestion is triggered only if at least one upload succeeded. The response separates the
    per-file upload results from the ingestion outcome.

    Args:
        files: File paths to ingest. Each must resolve to a regular file inside
            ``<working_directory>/.sra/custom-context/``; a relative path is resolved against that
            directory (so a name from ``list_custom_context_files`` — e.g. ``"policy.md"`` — can
            be passed directly). Paths outside it are rejected, as are unsupported types, files
            over 50 MiB (the largest the Knowledge Base indexes), and files another user owns or
            that have a second hard link.
        working_directory: Base directory holding the ``.sra`` folder. Defaults to the session's
            working directory.
        knowledge_base_id: KB id. Defaults to the ``SRA_KNOWLEDGE_BASE_ID`` env var; when that is
            set, a different id is refused. The data source the ingestion job runs on is not an
            argument: it is read only from the ``SRA_KB_DATA_SOURCE_ID`` env var.
        region: AWS region. Defaults to ``SRA_KB_REGION`` then ``AWS_REGION``.
        force_reindex: Skip the idempotency token so Bedrock cannot replay a prior job. Not a
            guarantee that a job runs: Bedrock permits one job per KB at a time, so a
            ConflictException still comes back as ``already_in_progress`` with ``triggered`` False.
            Normal re-ingestion needs this off — an edited file changes its digest and re-indexes
            on its own. Set it only when the content is unchanged but the *index* is not there:
            the knowledge base was rebuilt in place, or an object was deleted and the identical
            bytes re-staged. Without it those cases replay the prior job and report
            ``reused_prior_job`` as if the content were still indexed. Takes effect only when at
            least one upload succeeded, since that is what triggers ingestion at all, so a rebuilt
            KB needs one file still staged to re-upload — unchanged bytes will do, nothing here
            compares against S3. What Bedrock re-embeds once the job runs is its own decision, so
            this buys a fresh job rather than a guaranteed re-embed of every document.
        customer_confirmed: Whether the customer has approved this upload. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, nothing is uploaded and no ingestion job is started; the
            refusal names the file count and the destination for you to present. Its dry run says
            what happens to a document after ingestion; present all of it.

    Returns:
        On success: {"status": "success", "data": {"uploaded": [...], "rejected": [...],
            "uploaded_count": int, "rejected_count": int, "ingestion": {...},
            "directory": str}} — ``directory`` is the resolved sandbox the files came from,
            which the agent should report to the customer alongside the per-file results.
            Every entry in ``uploaded`` and ``rejected`` carries the caller's path string verbatim
            under ``file``, so correlate by exact match. Paths that resolve to the same file are
            processed once, so a list naming one file twice (``["policy.md", "./policy.md"]``)
            yields a single entry under the string that was seen first and no entry at all for the
            duplicate — the counts describe distinct files, not the length of ``files``.
        On failure: {"status": "error", "error_type": "validation"|..., "message": "..."}
        Unconfirmed: {"status": "error", "error_type": "confirmation_required", "message": "..."}
    """
    if not isinstance(files, list) or not files:
        return validation_error("files must be a non-empty list of file paths.")

    # Direct-library-caller defence only: both framework paths validate this bool with lax pydantic
    # before the call lands (strands validate_input; FastMCP call_fn_with_arg_validation, whose
    # ArgModelBase sets no strict=True), so a model's "false"/"0" arrives already coerced to False
    # and an unrecognized value is rejected upstream. A bare Python call reaches the function
    # unvalidated -- DecoratedFunctionTool.__call__ forwards straight to _tool_func -- and there
    # "false" is truthy: it would force the very job this parameter exists to avoid. Named rather
    # than coerced, as gating.py does.
    if not isinstance(force_reindex, bool):
        return validation_error(
            f"force_reindex arrived as {type(force_reindex).__name__}, not a boolean -- send the "
            f"JSON literal true or false, unquoted."
        )

    # The destination is configuration, never caller input: this tool's caller is an LLM acting on
    # content it read, so a bucket taken from the call would be a confused-deputy lever to redirect
    # the customer's documents out of their account. Reading it only from the env removes that.
    bucket = os.environ.get("SRA_CONTENT_BUCKET", "").strip()
    if not bucket:
        return validation_error("SRA_CONTENT_BUCKET env var is not set.")

    kb_id, mismatch = configured_resource(
        knowledge_base_id, KNOWLEDGE_BASE_ID_ENV, "knowledge_base_id"
    )
    if mismatch is not None:
        return validation_error(mismatch)
    if not kb_id:
        return validation_error(
            f"No knowledge_base_id provided and {KNOWLEDGE_BASE_ID_ENV} env var not set."
        )

    # What is indexed is what later retrievals return, and they are screened by the guardrail, so
    # nothing is uploaded to a knowledge base that has none.
    _, unguarded = require_kb_guardrail(upload=True)
    if unguarded is not None:
        return unguarded

    effective_region = resolve_kb_region(region)
    if not effective_region:
        return validation_error(KB_REGION_REQUIRED_MSG)

    # Validate the working directory (allowlist/denylist, symlink-safe) before touching disk,
    # then derive the sandbox the requested files must sit inside.
    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error:
        return dir_error
    state_refusal = custom_context_refusal(get_sra_dir(effective_dir))
    if state_refusal is not None:
        return state_refusal
    custom_dir = (get_sra_dir(effective_dir) / CUSTOM_CONTEXT_DIR).resolve()

    accepted, rejected = _validate_paths(files, custom_dir)

    # Resolved only when something is eligible to upload, and before the first upload, so a
    # missing id fails the call rather than stranding objects nothing will index.
    # Read only from the env, like the bucket: with an argument and the env var unset, the model
    # would choose which data source the job runs on, with nothing to check it against.
    ds_id = ""
    bucket_owner = ""
    # The content hash approved for each file, by path. Filled where the call is gated.
    approved_digests: Dict[str, str] = {}
    if accepted:
        ds_id = os.environ.get("SRA_KB_DATA_SOURCE_ID", "").strip()
        if not ds_id:
            return validation_error(
                "SRA_KB_DATA_SOURCE_ID env var is not set. It is the id of the data source on "
                f"knowledge base {kb_id} that indexes {CUSTOM_CONTENT_PREFIX} (the stack's "
                "SraDataSourceId output); StartIngestionJob cannot be called without it."
            )

        # Gated here rather than at the top of the call: after validation, so the summary names the
        # files that would actually be uploaded and a destination that resolves, and before the
        # first upload, so a refused call sends no bytes and starts no ingestion job. Only
        # reached when something is eligible -- with nothing accepted the call uploads nothing
        # anyway, and refusing it would ask the customer to approve a batch that does not exist.
        #
        # The granularity is one boolean for the batch, not one per file: the customer approves
        # this dry run, presented with list_custom_context_files' listing of what is staged, so a
        # per-file parameter would put N prompts in front of the same information.
        # The names were chosen outside this server, so each is quoted as data.
        quoted_names = [
            quote_untrusted(json.dumps(entry, ensure_ascii=False)) for entry, _, _ in accepted
        ]
        approved_states = {str(path): _file_state(path) for _, path, _ in accepted}
        approved_digests = {path: state[3] for path, state in approved_states.items()}
        refusal = require_confirmation(
            customer_confirmed,
            tool="ingest_custom_context",
            summary=(
                f"Would write {len(accepted)} file(s) from {quote_untrusted(str(custom_dir))}, "
                f"{', '.join(quoted_names)}, to s3://{bucket}/{CUSTOM_CONTENT_PREFIX} in the "
                f"customer's own account, then start a Knowledge Base ingestion job to index them."
                + (" The job is forced to run even for unchanged files." if force_reindex else "")
                + (f" {len(rejected)} requested path(s) would be rejected." if rejected else "")
                + f" {retention_disclosure(bucket)}"
            ),
            payload={
                "bucket": bucket,
                "knowledge_base_id": kb_id,
                "data_source_id": ds_id,
                "region": effective_region,
                "custom_dir": custom_dir,
                "files": sorted(str(path) for _, path, _ in accepted),
                "force_reindex": force_reindex,
            },
            # Size, modification time and content hash of the files this call names, so a file
            # edited after the dry run needs a new one, and so does a confirmed call whose file
            # list drifted. Each file is read in full for this on the dry run, the confirmed call
            # and the recheck, three reads of at most the 50 MiB file cap on top of the upload.
            # The hashes are also what the upload is held to: the bytes sent for a file must hash
            # to the one approved here, on every path, force_reindex included.
            state={"files": sorted(approved_states.values())},
            scope=str(custom_dir),
            # The person may take minutes to answer, so the files are read again once they
            # approve, and a file whose size, modification time or content changed while they
            # were asked is refused rather than uploaded. A change after the recheck is caught by
            # the upload itself, which hashes the bytes it sends and compares them with the
            # approved digest.
            recheck=lambda: {"files": sorted(_file_state(path) for _, path, _ in accepted)},
        )
        if refusal is not None:
            return refusal

        # Clears group and other access on .sra/ and custom-context/ before the uploads, so no other
        # user can add or rename files directly in them.
        narrow_dir_to_owner(get_sra_dir(effective_dir))
        narrow_dir_to_owner(custom_dir)

        # The bucket is in the caller's own account, so each upload names that account as its
        # owner and S3 refuses a same-named bucket owned by another account.
        bucket_owner, owner_error = caller_account_id(effective_region)
        if owner_error is not None:
            return sanitized_error(owner_error)

    uploaded: List[Dict[str, str]] = []
    # Inputs to the idempotency token: one "<key>\n<content digest>" entry per uploaded object, plus
    # a final "<kb_id>\n<ds_id>" entry appended below that scopes the token to the destination. Kept
    # separate from `uploaded` so the digests stay an internal detail of the token rather than part
    # of this tool's response contract.
    token_parts: List[str] = []
    for entry, path, checked in accepted:
        # Key = prefix + path relative to the sandbox, so same-basename files in different
        # subdirectories map to distinct objects; a same-path re-upload overwrites the same key.
        # as_posix keeps keys forward-slashed on any OS.
        key = f"{CUSTOM_CONTENT_PREFIX}{path.relative_to(custom_dir).as_posix()}"

        # The file is read once here, into the buffer that is hashed and then sent, and the digest
        # of that buffer must equal the one the person approved, so a same-user write in place
        # after the approval cannot change what is sent. Done on every path, force_reindex
        # included, since the digest is what the approval covers, not only an input to the
        # idempotency token.
        #
        # The open() needs its own guard, sitting outside safe_call's: it is the first open() of
        # the file (_validate_paths only stats it), so a file that stats fine but cannot be opened
        # (permissions, or a delete between validation and here) has to surface as a per-file
        # rejection rather than as a generic upload failure later. So does a read that fails
        # partway, which is caught here, before anything is sent.
        try:
            handle = open(path, "rb", opener=no_follow_opener)
        except OSError as exc:
            # "rejected", not "failed": nothing was uploaded, and the ingestion outcome below reads
            # that distinction. Same wording _validate_paths gives an unreadable entry.
            rejected.append(
                {"file": entry, "status": "rejected", "error": unreadable_path_reason(exc)}
            )
            continue
        # The checks and the single read below use this one descriptor, never the path again, so a
        # file in a subfolder the user made group-writable cannot be swapped in between. What is
        # uploaded is the buffer that read filled, once its digest equals the approved one.
        with handle:
            try:
                # The owner and hard-link checks again, on the descriptor that is hashed and
                # uploaded. O_NOFOLLOW covers only the last component of the path, so the
                # descriptor must also be the file _validate_paths stat'ed, not one reached through
                # a parent directory swapped since. The size is checked again too, so a file that
                # grew past the limit after _validate_paths is rejected here rather than uploaded
                # and then not indexed. The device and inode check is POSIX only, like the other
                # descriptor checks.
                fd_refusal = state_fd_refusal(path, handle.fileno(), action="read")
                opened = os.fstat(handle.fileno())
                if (
                    fd_refusal is None
                    and local_io.POSIX_CHECKS_APPLY
                    and (opened.st_dev, opened.st_ino) != checked
                ):
                    fd_refusal = "the file changed after it was checked"
                size = opened.st_size
                body = (
                    b""
                    if fd_refusal is not None or size > MAX_CONTEXT_FILE_BYTES
                    else _read_bounded(handle, size)
                )
            except OSError as exc:
                rejected.append(
                    {"file": entry, "status": "rejected", "error": unreadable_path_reason(exc)}
                )
                continue
            if fd_refusal is not None:
                rejected.append({"file": entry, "status": "rejected", "error": fd_refusal})
                continue
            if size > MAX_CONTEXT_FILE_BYTES:
                rejected.append(
                    {"file": entry, "status": "rejected", "error": oversize_reason(size)}
                )
                continue

            hexdigest = hashlib.sha256(body).hexdigest()
            if hexdigest != approved_digests.get(str(path)):
                # Not the bytes the person approved: written in place after the approval, which
                # keeps the device and inode the checks above compare. Nothing is sent for it.
                logger.warning(
                    "Not uploading %s: its bytes differ from the ones approved.",
                    for_log(str(path)),
                )
                rejected.append(
                    {
                        "file": entry,
                        "status": "rejected",
                        "error": (
                            "the file changed after you approved it, so it was not uploaded. Ask "
                            "for a new dry run, show the customer what it names, and confirm "
                            "again."
                        ),
                    }
                )
                continue
            buffer = io.BytesIO(body)

            def _put(
                client: Any,
                _handle: BinaryIO = buffer,
                _key: str = key,
                _digest: str = hexdigest,
            ) -> Dict[str, Any]:
                """Upload one file to S3 under the custom prefix.

                Returns the object key and the SHA-256 of the bytes sent, which is the one the
                person approved, not an integrity check (S3 owns that), but an input to the
                ingestion idempotency token, which needs to tell an edited file apart from a
                literal retry. Computed above rather than here so safe_call's credential-refresh
                retry re-attempts only the upload.

                Uploaded via client.upload_fileobj from the buffer that was read once, hashed and
                compared with the approved digest above, so what is sent is what was approved
                whatever happens to the file afterwards. The file is held in memory while it is
                uploaded, up to MAX_CONTEXT_FILE_BYTES, one at a time. The upload needs
                ``kms:GenerateDataKey`` on the bucket's key, besides the S3 write permissions. It is
                one PutObject, since the buffer is below the multipart threshold, so ``kms:Decrypt``
                is not used. No encryption parameters are passed, so the bucket's default SSE-KMS
                encryption applies. ``ExpectedBucketOwner`` is passed, so the upload is refused
                unless the caller's own account owns the bucket.
                """
                # An earlier attempt leaves the buffer at EOF, so each attempt starts from the
                # beginning. _KeepOpen below stops s3transfer closing it.
                _handle.seek(0)
                client.upload_fileobj(
                    _KeepOpen(_handle),
                    bucket,
                    _key,
                    ExtraArgs={"ExpectedBucketOwner": bucket_owner},
                    Config=_UPLOAD_TRANSFER_CONFIG,
                )
                return {"key": _key, "digest": _digest}

            result = safe_call("s3", effective_region, "upload_fileobj", _put)
            if result["status"] == "success":
                # Report the caller's raw entry (not str(path)) so uploaded[] speaks the same
                # convention as rejected[] and the agent can correlate by exact string. The
                # sandbox-relative identity is still available as `key`.
                uploaded.append({"file": entry, "status": "uploaded", "key": key})
                if not force_reindex:
                    # Nothing collects token parts on the forced path: no token is built from
                    # them.
                    token_parts.append(f"{key}\n{result['data']['digest']}")
                continue

            # Fail fast on access-denied: a permission misconfiguration recurs for every remaining
            # file, so return one actionable error instead of N identical failures.
            if error_type_of(result) == ErrorType.ACCESS_DENIED.value:
                # ErrorResponse carries no data field, so partial progress cannot ride along with
                # the error. Log the keys already in content/custom/: the next ingestion job picks
                # them up.
                if uploaded:
                    logger.warning(
                        "Aborting on access denied after %d file(s) already uploaded: %s",
                        len(uploaded),
                        ", ".join(item["key"] for item in uploaded),
                    )
                # Replace the raw AWS message, keep the classification (see sanitized_error).
                return sanitized_error(result)
            # Any other single-object error is object-specific: record it under the caller's raw
            # entry (matching the validation rejections' convention) and continue, so one bad file
            # never discards the batch. sanitized_message keeps ARN/endpoint detail out of the
            # message while keeping the operation and AWS code, so N files failing on one cause are
            # diagnosable rather than N identical "an unexpected error occurred" rows.
            rejected.append({"file": entry, "status": "failed", "error": sanitized_message(result)})

    # Trigger ingestion only when something new landed: a job over zero objects is wasted.
    ingestion: Dict[str, Any]
    if uploaded:
        if force_reindex:
            # Token omitted, so Bedrock cannot replay anything -- which is not the same as a job
            # always running: one job per KB at a time means a ConflictException still comes back
            # as already_in_progress with triggered False, and _classify_fresh_start reads it as
            # such. Nothing here is token-specific, so classify it as a plain fresh start rather
            # than routing through _interpret_ingestion, whose terminal-status branches exist only
            # to recognize a replay: a COMPLETE from a genuinely new job is not reuse, and reading
            # it as reuse would report "already indexed" about a job that never ran for this
            # content.
            ingest_result = _start_ingestion_job(effective_region, kb_id, ds_id)
            ingestion = _classify_fresh_start(ingest_result)
        else:
            # Idempotency token derived from uploaded *content*, not keys alone: re-ingesting an
            # edited file keeps its key, so a key-only token would look like a duplicate and no job
            # would run over the new bytes. Sorting makes it order-independent; a hex digest fits
            # Bedrock's 33-256 char token rule.
            #
            # kb_id/ds_id are folded in because the token stands for "this content was indexed
            # *there*", not merely "these bytes were seen". Keyed on content alone, re-staging the
            # same bytes against a KB rebuilt under new ids replayed the prior COMPLETE job:
            # reused_prior_job=True, triggered=False, no error, and the steering reads a
            # detail-with-no-error as benign — so the agent reported content as indexed in a data
            # source that had never seen it. Scoping the token to the destination makes that a
            # genuinely new job. It does not cover a rebuild that reuses the same ids (or an object
            # deleted and re-staged byte-identical), which is what force_reindex is for.
            token_parts.append(f"{kb_id}\n{ds_id}")
            client_token = hashlib.sha256(
                "\n".join(sorted(token_parts)).encode("utf-8")
            ).hexdigest()

            # One call with the content token; _interpret_ingestion classifies it and, on a replayed
            # FAILED/STOPPED job, retries without the token so unchanged content still re-indexes.
            ingest_result = _start_ingestion_job(effective_region, kb_id, ds_id, client_token)
            ingestion = _interpret_ingestion(ingest_result, effective_region, kb_id, ds_id)
    elif any(item.get("status") == "failed" for item in rejected):
        # "failed" is only ever set on an attempted upload, so every file failed on AWS's side, not
        # the caller's: reporting validation here would say fix your input when the fix is to retry.
        ingestion = _ingestion_outcome(
            error="all file uploads failed, so ingestion was not triggered",
            error_type=ErrorType.UNEXPECTED.value,
        )
    else:
        # Every path was rejected pre-upload (or none supplied) — a caller-input condition,
        # hence validation. _ingestion_outcome keeps the same key set as the other branches.
        ingestion = _ingestion_outcome(
            error="no files were uploaded, so ingestion was not triggered",
            error_type=ErrorType.VALIDATION.value,
        )

    logger.info(
        "Custom-context ingestion from %s: %d uploaded, %d rejected, ingestion triggered=%s",
        custom_dir,
        len(uploaded),
        len(rejected),
        ingestion.get("triggered"),
    )

    return success_response(
        {
            "uploaded": uploaded,
            "rejected": rejected,
            "uploaded_count": len(uploaded),
            "rejected_count": len(rejected),
            "ingestion": ingestion,
            # The sandbox these files came from, named so the customer's confirmation and the
            # activity log both identify which folder was used.
            "directory": str(custom_dir),
        }
    )
