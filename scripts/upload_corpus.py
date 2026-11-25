# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# The pin and exclude-newer are the boto3 pin and the --exclude-newer date in the published tree's
# root constraints.txt.
# /// script
# requires-python = ">=3.12"
# dependencies = ["boto3==1.43.116"]
#
# [tool.uv]
# exclude-newer = "2026-10-21T00:00:00Z"
# ///
"""Load the Security Architect Agent for AWS corpus into a deployed knowledge base stack.

For the customer stack only. A stack with a content sync is refused, since the sync owns its
bucket and its provenance. Run with your own AWS credentials rather than the agent's operator role:

    uv run scripts/upload_corpus.py --stack-name <your knowledge base stack> --region us-east-1

It reads the stack's outputs, uploads ``corpus/rag/`` and ``corpus/strategic/`` to the content
bucket, starts an ingestion job, waits for it to finish, and records the result in the stack's
provenance parameter. Run it again after fetching a new release: unchanged files are not
re-uploaded, and files a release removed are deleted from the bucket, so withdrawn guidance stops
being retrieved. A run that would change nothing, over a load already recorded as complete, stops
there without starting a job. A whole directory can't be withdrawn this way: one the release
leaves out is left in place, and an empty one is refused.

What it records, and why a script rather than ``aws s3 sync``
-------------------------------------------------------------
The agent reports how old the guidance it cites is, from the provenance parameter. A marker
written after a partial upload or a failed ingestion would claim a fresh corpus over a broken one,
so the parameter carries a status, and this script writes it at each step:

- ``in_progress`` before anything in the bucket changes,
- ``complete``, with the corpus fingerprint and time, only once the ingestion job has finished
  with no failed or skipped documents and no ``failureReasons``,
- ``failed`` when the load raises after that, including on Ctrl-C, so a previous ``complete`` stops
  describing a corpus that is no longer the one indexed.

Only ``content/rag/`` and ``content/strategic/`` are ever written or deleted. ``content/custom/``
holds the documents the agent uploads on your behalf and is never touched.

Permissions
-----------
The identity running this needs the following, and nothing here is granted to the operator role.
``<...>`` values are the stack's outputs. A run without them stops at the first call that needs
one, before ``complete`` is written.

- ``cloudformation:DescribeStacks`` on the stack.
- ``s3:ListBucket`` on the content bucket (``SraKnowledgeBaseBucketArn``).
- ``s3:GetObject``, ``s3:PutObject`` and ``s3:DeleteObject`` on ``<bucket>/content/rag/*`` and
  ``<bucket>/content/strategic/*``. ``GetObject`` is for ``HeadObject``, which is how unchanged
  files are skipped.
- ``kms:GenerateDataKey`` on the bucket key (``SraKnowledgeBaseBucketKeyArn``). The bucket is
  SSE-KMS, so an upload without it is refused with ``AccessDenied``.
- ``bedrock:StartIngestionJob`` and ``bedrock:GetIngestionJob`` on the knowledge base
  (``SraKnowledgeBaseArn``).
- ``ssm:GetParameter`` and ``ssm:PutParameter`` on the provenance parameter,
  ``arn:aws:ssm:<region>:<account>:parameter<SraProvenanceParameterName>``. The output already
  starts with ``/``, so it follows ``parameter`` directly.
"""

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

import boto3
import botocore
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session

# Repository directory -> bucket prefix. Uploads and deletes are scoped to these prefixes.
# "content/custom/" is absent: it holds the customer's own documents.
CORPUS_PREFIXES: Dict[str, str] = {
    "rag": "content/rag/",
    "strategic": "content/strategic/",
}

# The directory every release has. Without it there is nothing to load.
REQUIRED_DIRECTORY = "rag"

# The file types the knowledge base ingests, all of which the corpus holds. A file of any other type
# fails ingestion as an unsupported format, so it would fail every load.
INGESTIBLE_SUFFIXES = (".md", ".py", ".yaml", ".yml", ".json", ".txt")

# Files operating systems write into folders on their own. Skipped like dotfiles, rather than
# refused as content of an unsupported type.
OS_BOOKKEEPING_NAMES = ("thumbs.db", "desktop.ini")

# The largest file the knowledge base ingests. A larger one is ignored rather than counted as a
# failed document, so it is refused before the load instead. The same limit as Core's
# MAX_CONTEXT_FILE_BYTES, which this script runs without and cannot import. A test checks the two
# agree.
MAX_FILE_BYTES = 50 * 1024 * 1024

# The stack outputs this script reads, by output key, on the named stack.
OUTPUT_KNOWLEDGE_BASE_ID = "SraKnowledgeBaseId"
OUTPUT_DATA_SOURCE_ID = "SraDataSourceId"
OUTPUT_BUCKET_NAME = "SraKnowledgeBaseBucketName"
OUTPUT_PROVENANCE_PARAMETER = "SraProvenanceParameterName"
REQUIRED_OUTPUTS = (
    OUTPUT_KNOWLEDGE_BASE_ID,
    OUTPUT_DATA_SOURCE_ID,
    OUTPUT_BUCKET_NAME,
    OUTPUT_PROVENANCE_PARAMETER,
)
# Output only on a stack with a content sync.
OUTPUT_SYNC_LAMBDA = "SraSyncLambdaArn"

# The provenance document's status values. The agent reports a version and an age only for
# STATUS_COMPLETE.
STATUS_IN_PROGRESS = "in_progress"
STATUS_COMPLETE = "complete"
STATUS_FAILED = "failed"

# Ingestion job states after which the job will not change again.
TERMINAL_JOB_STATES = ("COMPLETE", "FAILED", "STOPPED")

# User metadata on each uploaded object, carrying its content hash for the next run to compare.
SHA256_METADATA_KEY = "sha256"

DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
DEFAULT_TIMEOUT_SECONDS = 3600
POLL_SECONDS = 10

# A data source runs one ingestion job at a time, and the agent starts one when it ingests custom
# context. Refusals that clear on their own are retried until --timeout.
START_RETRY_CODES = ("ConflictException", "ServiceQuotaExceededException", "ThrottlingException")
START_RETRY_SECONDS = 15


class Stack(NamedTuple):
    """The stack outputs a load acts on."""

    knowledge_base_id: str
    data_source_id: str
    bucket: str
    provenance_parameter: str
    # The account that created the stack, and so its bucket. Every bucket call sends it as
    # ExpectedBucketOwner, so a same-named bucket owned by another account is refused.
    owner: str


class LocalFile(NamedTuple):
    """A corpus file and where it goes."""

    path: Path
    key: str
    sha256: bytes


class PrefixPlan(NamedTuple):
    """What one bucket prefix needs, to hold exactly the release's files."""

    prefix: str
    upload: List[LocalFile]
    unchanged: int
    delete: List[str]


class LoadFailed(Exception):
    """A load that ran and did not produce a complete corpus."""


def read_stack(cloudformation: Any, stack_name: str) -> Stack:
    """Read the outputs this script needs off the named stack.

    Args:
        cloudformation: A CloudFormation client.
        stack_name: The knowledge base stack's name.

    Returns:
        The stack's outputs.

    Raises:
        LoadFailed: An output is missing or empty, so this is not a knowledge base stack, or the
            stack has a content sync.
    """
    stacks = cloudformation.describe_stacks(StackName=stack_name)["Stacks"]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stacks[0].get("Outputs", [])}
    missing = [key for key in REQUIRED_OUTPUTS if not outputs.get(key)]
    if missing:
        raise LoadFailed(
            f"Stack {stack_name} has no {', '.join(missing)} output. "
            "Is it a knowledge base stack, and has it finished deploying?"
        )
    if OUTPUT_SYNC_LAMBDA in outputs:
        raise LoadFailed(
            f"Stack {stack_name} has a content sync, which loads its corpus. This script is for "
            "the customer stack."
        )
    return Stack(
        knowledge_base_id=outputs[OUTPUT_KNOWLEDGE_BASE_ID],
        data_source_id=outputs[OUTPUT_DATA_SOURCE_ID],
        bucket=outputs[OUTPUT_BUCKET_NAME],
        provenance_parameter=outputs[OUTPUT_PROVENANCE_PARAMETER],
        owner=stacks[0]["StackId"].split(":")[4],
    )


def local_files(corpus_dir: Path, directory: str, prefix: str) -> List[LocalFile]:
    """List the files under one corpus directory, with their destination keys.

    Args:
        corpus_dir: The corpus root.
        directory: The directory under it, a key of ``CORPUS_PREFIXES``.
        prefix: The bucket prefix it maps to.

    Hidden files and directories, such as the ``.DS_Store`` Finder writes, are skipped, as are the
    ``Thumbs.db`` and ``desktop.ini`` Windows writes. Symlinks are
    skipped so the load uploads only what is in the corpus, not what a link points at.

    Returns:
        Every file under the directory, sorted by key.

    Raises:
        LoadFailed: A file is not one of ``INGESTIBLE_SUFFIXES``, or is over ``MAX_FILE_BYTES``.
            Refused before anything changes, naming the file, rather than uploaded to fail
            ingestion.
    """
    root = corpus_dir / directory
    files = []
    unsupported = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file():
            continue
        if any(part.startswith(".") for part in relative.parts):
            continue
        if path.name.lower() in OS_BOOKKEEPING_NAMES:
            continue
        if path.suffix.lower() not in INGESTIBLE_SUFFIXES or path.stat().st_size > MAX_FILE_BYTES:
            unsupported.append(str(root / relative))
            continue
        key = prefix + relative.as_posix()
        files.append(LocalFile(path, key, hashlib.sha256(path.read_bytes()).digest()))
    if unsupported:
        raise LoadFailed(
            f"{len(unsupported)} file(s) the knowledge base cannot ingest, first {unsupported[0]}. "
            f"Remove them; only {', '.join(INGESTIBLE_SUFFIXES)} files of up to "
            f"{MAX_FILE_BYTES // (1024 * 1024)} MiB are loaded."
        )
    return files


def corpus_fingerprint(files: List[LocalFile], kept: Sequence[Tuple[str, str]] = ()) -> str:
    """Identify the corpus a load produced.

    A SHA-256 over the sorted ``key=hash`` lines, so it moves when any file is added, removed or
    changed, and not otherwise.

    Args:
        files: Every file the load uploaded or found unchanged.
        kept: ``(key, hash)`` of each object left in place under a prefix this release has no
            directory for. They are still indexed, so they are part of the corpus. The hash is the
            sha256 this script recorded on upload, so a kept object hashes as it did when it was
            uploaded.

    Returns:
        A hex digest.
    """
    lines = sorted(
        [f"{f.key}={f.sha256.hex()}" for f in files] + [f"{key}={digest}" for key, digest in kept]
    )
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def _existing_objects(s3: Any, stack: Stack, prefix: str) -> Iterator[Tuple[str, str]]:
    """List the objects under a prefix.

    Args:
        s3: An S3 client.
        stack: The stack, for its content bucket and owner.
        prefix: The prefix to list.

    Yields:
        Each object's key and ETag.
    """
    pages = s3.get_paginator("list_objects_v2").paginate(
        Bucket=stack.bucket, Prefix=prefix, ExpectedBucketOwner=stack.owner
    )
    for page in pages:
        for item in page.get("Contents", []):
            yield item["Key"], item.get("ETag", "")


def _recorded_sha256(s3: Any, stack: Stack, key: str) -> Optional[str]:
    """Return the sha256 this script recorded on an object when it uploaded it.

    Args:
        s3: An S3 client.
        stack: The stack, for its content bucket and owner.
        key: The object's key.

    Returns:
        The hex digest, or None for an object this script did not upload.
    """
    head = s3.head_object(Bucket=stack.bucket, Key=key, ExpectedBucketOwner=stack.owner)
    recorded = head.get("Metadata", {}).get(SHA256_METADATA_KEY)
    return str(recorded) if recorded else None


def _is_unchanged(s3: Any, stack: Stack, file: LocalFile) -> bool:
    """Say whether the bucket already holds this file's content under its key.

    Compared by the SHA-256 this script records on each object it uploads, because the bucket is
    versioned and keeps noncurrent versions indefinitely, so re-uploading an unchanged file keeps
    another copy of it. Not by ETag, which is not a content hash under SSE-KMS.

    Args:
        s3: An S3 client.
        stack: The stack, for its content bucket and owner.
        file: The local file.

    Returns:
        True when the recorded hash matches.
    """
    return _recorded_sha256(s3, stack, file.key) == file.sha256.hex()


def plan_prefix(s3: Any, stack: Stack, prefix: str, files: List[LocalFile]) -> PrefixPlan:
    """Work out what one bucket prefix needs, changing nothing.

    Args:
        s3: An S3 client.
        stack: The stack, for its content bucket and owner.
        prefix: The prefix, one of ``CORPUS_PREFIXES``' values.
        files: The files that belong under it.

    Returns:
        The files to upload and the keys to delete.
    """
    existing = {key for key, _ in _existing_objects(s3, stack, prefix)}
    upload = [f for f in files if not (f.key in existing and _is_unchanged(s3, stack, f))]
    stale = sorted(existing - {f.key for f in files})
    return PrefixPlan(prefix, upload, len(files) - len(upload), stale)


def apply_plan(s3: Any, stack: Stack, plan: PrefixPlan) -> None:
    """Make one bucket prefix hold exactly the release's files.

    Args:
        s3: An S3 client.
        stack: The stack, for its content bucket and owner.
        plan: What the prefix needs.

    Raises:
        LoadFailed: A delete was refused.
    """
    for file in plan.upload:
        s3.put_object(
            Bucket=stack.bucket,
            ExpectedBucketOwner=stack.owner,
            Key=file.key,
            Body=file.path.read_bytes(),
            Metadata={SHA256_METADATA_KEY: file.sha256.hex()},
        )
    for start in range(0, len(plan.delete), 1000):
        batch = [{"Key": key} for key in plan.delete[start : start + 1000]]
        errors = s3.delete_objects(
            Bucket=stack.bucket,
            Delete={"Objects": batch, "Quiet": True},
            ExpectedBucketOwner=stack.owner,
        ).get("Errors", [])
        if errors:
            first = errors[0]
            raise LoadFailed(
                f"Could not delete {len(errors)} withdrawn file(s), first {first.get('Key')}: "
                f"{first.get('Code')} {first.get('Message')}"
            )


def start_ingestion(bedrock: Any, stack: Stack, timeout_seconds: float) -> str:
    """Start an ingestion job, waiting out one that is already running.

    Args:
        bedrock: A bedrock-agent client.
        stack: The stack's outputs.
        timeout_seconds: How long to keep retrying a refusal in ``START_RETRY_CODES``.

    Returns:
        The job id.

    Raises:
        LoadFailed: The refusal had not cleared by the timeout.
    """
    deadline = time.monotonic() + timeout_seconds
    reported = None
    while True:
        try:
            response = bedrock.start_ingestion_job(
                knowledgeBaseId=stack.knowledge_base_id,
                dataSourceId=stack.data_source_id,
                description="scripts/upload_corpus.py",
            )
            return str(response["ingestionJob"]["ingestionJobId"])
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code")
            if code not in START_RETRY_CODES:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LoadFailed(
                    f"Could not start an ingestion job after {timeout_seconds:.0f}s ({code}). "
                    "Another job may still be running. Run this again when it finishes."
                ) from e
            if code != reported:
                print(
                    f"Could not start an ingestion job yet ({code}); retrying for up to "
                    f"{remaining:.0f}s."
                )
                reported = code
            time.sleep(START_RETRY_SECONDS)


def wait_for_ingestion(
    bedrock: Any, stack: Stack, job_id: str, timeout_seconds: float
) -> Dict[str, Any]:
    """Poll an ingestion job until it reaches a terminal state.

    Args:
        bedrock: A bedrock-agent client.
        stack: The stack's outputs.
        job_id: The job to wait for.
        timeout_seconds: How long to wait before giving up.

    Returns:
        The job, as ``GetIngestionJob`` describes it.

    Raises:
        LoadFailed: The job did not finish in time.
    """
    deadline = time.monotonic() + timeout_seconds
    while True:
        job = bedrock.get_ingestion_job(
            knowledgeBaseId=stack.knowledge_base_id,
            dataSourceId=stack.data_source_id,
            ingestionJobId=job_id,
        )["ingestionJob"]
        if job["status"] in TERMINAL_JOB_STATES:
            return dict(job)
        if time.monotonic() >= deadline:
            raise LoadFailed(
                f"Ingestion job {job_id} was still {job['status']} after {timeout_seconds:.0f}s."
            )
        time.sleep(POLL_SECONDS)


def _count(value: Optional[int]) -> str:
    """Render a document count from a job's statistics.

    Args:
        value: The count, or None when the job did not report it.

    Returns:
        The count, or ``unknown``.
    """
    return "unknown" if value is None else str(value)


def check_ingestion(job: Dict[str, Any]) -> None:
    """Refuse a job that did not ingest every document.

    ``COMPLETE`` alone is not the test: a job completes with failed documents, and a corpus missing
    some of its guidance is not the corpus a fingerprint names. Nor is the failed-document count:
    a file over the service's size limit is ignored, reported only in ``failureReasons``. Skipped
    documents count too: a reload of unchanged files reports none.

    Args:
        job: The finished job.

    Raises:
        LoadFailed: The job failed or was stopped, did not report both document counts, failed or
            skipped any document, or reported any reason.
    """
    statistics = job.get("statistics", {})
    failed = statistics.get("numberOfDocumentsFailed")
    skipped = statistics.get("numberOfDocumentsSkipped")
    if job["status"] == "COMPLETE" and (failed is None or skipped is None):
        raise LoadFailed(
            f"Ingestion job {job['ingestionJobId']} ended COMPLETE without a failed or skipped "
            "document count, so the load cannot be checked. Check the job in the Bedrock console, "
            "then run this again."
        )
    if (
        job["status"] == "COMPLETE"
        and failed == 0
        and skipped == 0
        and not job.get("failureReasons")
    ):
        return
    reasons = "; ".join(job.get("failureReasons", [])) or "no reason given"
    # The job covers the whole data source, content/custom/ included, so a document the agent
    # uploaded for the customer counts here too.
    raise LoadFailed(
        f"Ingestion job {job['ingestionJobId']} ended {job['status']} with {_count(failed)} failed "
        f"and {_count(skipped)} skipped document(s): {reasons}. The job covers content/custom/ too."
    )


def provenance_document(
    status: str,
    corpus_version: Optional[str],
    synced_at: Optional[datetime],
    knowledge_base_id: str,
    data_source_id: str,
) -> str:
    """Render the provenance document the agent reads.

    Args:
        status: One of the ``STATUS_*`` values.
        corpus_version: The corpus fingerprint, or None.
        synced_at: When the load completed, or None.
        knowledge_base_id: The knowledge base the document describes. The parameter outlives the
            stack, so after a redeploy under the same name the agent can tell an old document
            from one about its own knowledge base.
        data_source_id: The data source the load ingested into. The agent does not read it. A
            re-run reads it, since a replaced data source has ingested nothing even when the
            knowledge base and the bucket are unchanged.

    Returns:
        A compact JSON string.
    """
    return json.dumps(
        {
            "status": status,
            "corpus_version": corpus_version,
            "synced_at": synced_at.isoformat() if synced_at else None,
            "knowledge_base_id": knowledge_base_id,
            "data_source_id": data_source_id,
        }
    )


def recorded_provenance(ssm: Any, stack: Stack) -> Dict[str, Any]:
    """Read the provenance document the last load wrote.

    Args:
        ssm: An SSM client.
        stack: The stack's outputs, naming the parameter.

    Returns:
        The document, or an empty one when there is none or it is not a JSON object.
    """
    try:
        value = ssm.get_parameter(Name=stack.provenance_parameter)["Parameter"]["Value"]
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") != "ParameterNotFound":
            raise
        return {}
    try:
        document = json.loads(value)
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


def write_provenance(
    ssm: Any,
    stack: Stack,
    status: str,
    corpus_version: Optional[str] = None,
    synced_at: Optional[datetime] = None,
) -> None:
    """Write the stack's provenance parameter.

    Args:
        ssm: An SSM client.
        stack: The stack's outputs, naming the parameter and the knowledge base.
        status: One of the ``STATUS_*`` values.
        corpus_version: The corpus fingerprint, for a complete load.
        synced_at: When the load completed, for a complete load.
    """
    ssm.put_parameter(
        Name=stack.provenance_parameter,
        Value=provenance_document(
            status, corpus_version, synced_at, stack.knowledge_base_id, stack.data_source_id
        ),
        Type="String",
        Overwrite=True,
    )


def _reports_document_counts() -> bool:
    """Whether the installed botocore returns both document counts a load is checked against.

    botocore drops a response field its service model lacks, so an older one never reports
    ``numberOfDocumentsSkipped``.

    Returns:
        True when the bedrock-agent model carries both counts.
    """
    model = get_session().get_service_model("bedrock-agent")
    members = model.shape_for("IngestionJobStatistics").members
    return "numberOfDocumentsFailed" in members and "numberOfDocumentsSkipped" in members


def load(
    clients: Dict[str, Any],
    stack_name: str,
    corpus_dir: Path,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> str:
    """Load the corpus into the stack's knowledge base and record the outcome.

    Args:
        clients: ``cloudformation``, ``s3``, ``bedrock-agent`` and ``ssm`` clients, by name.
        stack_name: The knowledge base stack's name.
        corpus_dir: The corpus root, holding the directories in ``CORPUS_PREFIXES``.
        timeout_seconds: How long to wait for a running job to free up, and again for this
            load's job.

    Returns:
        The corpus fingerprint.

    Raises:
        LoadFailed: The load did not produce a complete corpus. The parameter then says
            ``failed``, unless the failure came before ``in_progress`` was written. If writing
            ``failed`` or ``complete`` is itself refused, it is left at ``in_progress``, which the
            agent reports as a load still running.
    """
    # Refuses a botocore without both document counts before anything is read or written.
    if not _reports_document_counts():
        raise LoadFailed(
            f"This botocore ({botocore.__version__}) does not report both document counts, so the "
            "load could not be checked. Run this with uv run, which installs one that does."
        )
    stack = read_stack(clients["cloudformation"], stack_name)
    present = {d: p for d, p in CORPUS_PREFIXES.items() if (corpus_dir / d).is_dir()}
    if REQUIRED_DIRECTORY not in present:
        raise LoadFailed(f"No corpus at {corpus_dir / REQUIRED_DIRECTORY}. Pass --corpus-dir.")
    for directory in CORPUS_PREFIXES.keys() - present.keys():
        # Not emptied: a release without this directory says nothing about what belongs there.
        print(f"No {corpus_dir / directory} in this release; leaving {CORPUS_PREFIXES[directory]}.")
    plan: List[Tuple[str, List[LocalFile]]] = []
    for directory, prefix in sorted(present.items()):
        files = local_files(corpus_dir, directory, prefix)
        if not files:
            # Syncing it would empty its prefix and then record a complete load.
            remedy = (
                "Restore its files, or pass --corpus-dir."
                if directory == REQUIRED_DIRECTORY
                else "Restore its files, or remove the directory to leave its prefix as it is."
            )
            raise LoadFailed(f"{corpus_dir / directory} has no files to load. {remedy}")
        plan.append((prefix, files))
    kept = [
        (key, _recorded_sha256(clients["s3"], stack, key) or f"etag:{etag}")
        for directory in sorted(CORPUS_PREFIXES.keys() - present.keys())
        for key, etag in _existing_objects(clients["s3"], stack, CORPUS_PREFIXES[directory])
    ]
    fingerprint = corpus_fingerprint([f for _, files in plan for f in files], kept)
    changes = [plan_prefix(clients["s3"], stack, prefix, files) for prefix, files in plan]

    ssm = clients["ssm"]
    if not any(c.upload or c.delete for c in changes):
        recorded = recorded_provenance(ssm, stack)
        # Only a complete load of this corpus into this knowledge base and data source. Any other
        # record runs the job, even with nothing to upload.
        if (
            recorded.get("status") == STATUS_COMPLETE
            and recorded.get("corpus_version") == fingerprint
            and recorded.get("knowledge_base_id") == stack.knowledge_base_id
            and recorded.get("data_source_id") == stack.data_source_id
        ):
            print("Nothing has changed since the last complete load, so no job was started.")
            return fingerprint
    # Written before the bucket changes. A refused write stops the run there.
    write_provenance(ssm, stack, STATUS_IN_PROGRESS)
    try:
        for change in changes:
            apply_plan(clients["s3"], stack, change)
            print(
                f"{change.prefix}: {len(change.upload)} uploaded, {change.unchanged} unchanged, "
                f"{len(change.delete)} deleted"
            )
        bedrock = clients["bedrock-agent"]
        job_id = start_ingestion(bedrock, stack, timeout_seconds)
        print(f"Started ingestion job {job_id}; waiting for it to finish.")
        job = wait_for_ingestion(bedrock, stack, job_id, timeout_seconds)
        print(f"Ingestion job {job_id} ended {job['status']}: {job.get('statistics', {})}")
        check_ingestion(job)
    except BaseException:
        # Any exception in the try, including KeyboardInterrupt and a refused check, records failed.
        try:
            write_provenance(ssm, stack, STATUS_FAILED)
        except Exception as e:
            # The original failure is the one to report.
            print(f"Could not record the failure in {stack.provenance_parameter}: {e}")
        raise
    write_provenance(ssm, stack, STATUS_COMPLETE, fingerprint, datetime.now(timezone.utc))
    return fingerprint


def corpus_release(corpus_dir: Path) -> str:
    """Read the corpus's release note, which says what upstream it was cut from and when.

    Args:
        corpus_dir: The corpus root.

    Returns:
        The note, or a placeholder when this release has none.
    """
    note = corpus_dir / "rag_version.txt"
    return note.read_text(encoding="utf-8").strip() if note.is_file() else "(no rag_version.txt)"


def main(argv: Optional[List[str]] = None) -> int:
    """Parse arguments, run a load, and report it.

    Args:
        argv: Arguments, defaulting to the command line.

    Returns:
        The exit status: 0 for a complete load, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--stack-name", required=True, help="The knowledge base stack's name.")
    parser.add_argument("--region", required=True, help="The region the stack is deployed in.")
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=DEFAULT_CORPUS_DIR,
        help="The corpus to load. Defaults to corpus/ next to this script's directory.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=(
            "Seconds to wait for a running ingestion job to free up, and again for this load's "
            "job, before recording the load as failed."
        ),
    )
    args = parser.parse_args(argv)

    session = boto3.Session(region_name=args.region)
    clients = {
        name: session.client(name) for name in ("cloudformation", "s3", "bedrock-agent", "ssm")
    }
    try:
        print(f"Corpus: {corpus_release(args.corpus_dir)}")
        fingerprint = load(clients, args.stack_name, args.corpus_dir, args.timeout)
    # OSError is a corpus file that can't be read. load() has already recorded failed if it got
    # past in_progress.
    except (LoadFailed, ClientError, BotoCoreError, OSError) as e:
        print(f"Load failed: {e}", file=sys.stderr)
        return 1
    print(f"Corpus {fingerprint} is loaded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
