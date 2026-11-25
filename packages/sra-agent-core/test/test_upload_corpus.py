# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/upload_corpus.py, the customer's corpus load.

S3 and SSM are moto. The ingestion job is a MagicMock because moto does not model Bedrock ingestion
jobs, and the job's outcome is exactly what these tests need to choose. DescribeStacks is a
MagicMock too: moto's CloudFormation imports its API Gateway models, which need a package this
closure does not carry.
"""

import importlib.util
import json
import re
import tomllib
from types import SimpleNamespace
from typing import Any, Dict, Optional
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from test_packaging import PACKAGE_ROOT, is_internal_build, repo_root

from sra_agent_core.helpers import clear_provenance_cache, kb_provenance
from sra_agent_core.tools._context_io import MAX_CONTEXT_FILE_BYTES

# Inside this package in the internal workspace, and at the repository root in the published tree.
# The internal build must find it; a tree without it skips.
_SCRIPT = repo_root() / "scripts" / "upload_corpus.py"
if not _SCRIPT.is_file():
    if is_internal_build():
        raise FileNotFoundError(f"scripts/upload_corpus.py is not in {PACKAGE_ROOT}")
    pytest.skip("scripts/upload_corpus.py is not in this tree", allow_module_level=True)
_spec = importlib.util.spec_from_file_location("upload_corpus", _SCRIPT)
assert _spec and _spec.loader
upload_corpus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(upload_corpus)

REGION = "us-west-2"
STACK = "my-knowledge-base"
ACCOUNT = "210987654321"
BUCKET = "sra-content-bucket"
PARAMETER = f"/sra/{STACK}/corpus-provenance"

# What the stack's outputs carry, under the output keys the published template uses. Pinned here
# by literal rather than read back off the script, so a renamed constant fails this test.
_OUTPUTS = {
    "SraKnowledgeBaseId": "KB12345678",
    "SraDataSourceId": "DS12345678",
    "SraKnowledgeBaseBucketName": BUCKET,
    "SraProvenanceParameterName": PARAMETER,
}


def _describing(outputs: Dict[str, str]) -> MagicMock:
    """A CloudFormation client whose one stack carries these outputs.

    Args:
        outputs: Output key to value.

    Returns:
        The client.
    """
    cloudformation = MagicMock()
    cloudformation.describe_stacks.return_value = {
        "Stacks": [
            {
                "StackName": STACK,
                "StackId": f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/id",
                "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()],
            }
        ]
    }
    return cloudformation


def _job(status: str = "COMPLETE", failed: int = 0, reasons=(), skipped: int = 0) -> Dict[str, Any]:
    """A GetIngestionJob response.

    Args:
        status: The job's status.
        failed: numberOfDocumentsFailed.
        reasons: failureReasons.
        skipped: numberOfDocumentsSkipped.

    Returns:
        The response.
    """
    return {
        "ingestionJob": {
            "ingestionJobId": "JOB1",
            "status": status,
            "statistics": {
                "numberOfDocumentsScanned": 3,
                "numberOfDocumentsFailed": failed,
                "numberOfDocumentsSkipped": skipped,
            },
            "failureReasons": list(reasons),
        }
    }


@pytest.fixture
def aws(monkeypatch):
    """Moto S3 and SSM, one knowledge base stack, and a mocked job.

    Yields:
        The clients, by the names the script takes.
    """
    monkeypatch.setattr(upload_corpus, "POLL_SECONDS", 0)
    monkeypatch.setattr(upload_corpus, "START_RETRY_SECONDS", 0)
    with mock_aws():
        cloudformation = _describing(_OUTPUTS)
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
        bedrock = MagicMock()
        bedrock.start_ingestion_job.return_value = {"ingestionJob": {"ingestionJobId": "JOB1"}}
        bedrock.get_ingestion_job.return_value = _job()
        yield {
            "cloudformation": cloudformation,
            "s3": s3,
            "bedrock-agent": bedrock,
            "ssm": boto3.client("ssm", region_name=REGION),
        }


@pytest.fixture
def corpus(tmp_path):
    """A corpus with both directories.

    Returns:
        The corpus root.
    """
    root = tmp_path / "corpus"
    (root / "rag" / "sra-solutions").mkdir(parents=True)
    (root / "rag" / "sra-solutions" / "README.md").write_text("# solution\n", encoding="utf-8")
    (root / "rag" / "sbo.md").write_text("outcomes\n", encoding="utf-8")
    (root / "strategic").mkdir()
    (root / "strategic" / "sra-core.md").write_text("core\n", encoding="utf-8")
    (root / "rag_version.txt").write_text("2026-07-10 (main)\n", encoding="utf-8")
    return root


def _keys(s3, prefix: str = "") -> set:
    """List the bucket's keys.

    Args:
        s3: The S3 client.
        prefix: Only keys under this prefix.

    Returns:
        The keys.
    """
    return {o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix).get("Contents", [])}


def _provenance(ssm) -> Optional[Dict[str, Any]]:
    """Read the provenance document the script wrote.

    Args:
        ssm: The SSM client.

    Returns:
        The document, or None when nothing was written.
    """
    try:
        return json.loads(ssm.get_parameter(Name=PARAMETER)["Parameter"]["Value"])
    except ClientError:
        return None


class TestTheCorpusLandsWhereTheDataSourceReadsIt:
    """The repository-to-bucket mapping, which a successful-looking run cannot show to be wrong."""

    def test_the_mapping_is_exactly_rag_and_strategic_under_content(self):
        assert upload_corpus.CORPUS_PREFIXES == {
            "rag": "content/rag/",
            "strategic": "content/strategic/",
        }

    def test_the_customers_own_documents_are_outside_every_prefix_it_writes(self):
        # content/custom/ is what ingest_custom_context uploads on the customer's behalf.
        for prefix in upload_corpus.CORPUS_PREFIXES.values():
            assert not "content/custom/".startswith(prefix)
            assert not prefix.startswith("content/custom/")

    def test_files_are_uploaded_under_their_mapped_prefix(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == {
            "content/rag/sra-solutions/README.md",
            "content/rag/sbo.md",
            "content/strategic/sra-core.md",
        }

    def test_without_corpus_dir_it_loads_the_corpus_next_to_its_scripts_directory(
        self, aws, corpus, tmp_path, monkeypatch
    ):
        # The published layout: scripts/upload_corpus.py beside corpus/, run from anywhere.
        (tmp_path / "scripts").mkdir()
        copy = tmp_path / "scripts" / "upload_corpus.py"
        copy.write_text(_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
        spec = importlib.util.spec_from_file_location("upload_corpus_copy", copy)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        monkeypatch.setattr(module, "POLL_SECONDS", 0)
        monkeypatch.setattr(module.boto3, "Session", lambda region_name: _Session(aws, region_name))
        # Somewhere unrelated, so a default resolved from the working directory would miss it.
        (tmp_path / "elsewhere").mkdir()
        monkeypatch.chdir(tmp_path / "elsewhere")

        assert module.main(["--stack-name", STACK, "--region", REGION]) == 0

        assert "content/rag/sbo.md" in _keys(aws["s3"])


class TestARunRecordsWhatItDid:
    """The provenance status, at each point a run can end."""

    def test_a_complete_load_records_complete_with_its_fingerprint(self, aws, corpus):
        fingerprint = upload_corpus.load(aws, STACK, corpus)

        document = _provenance(aws["ssm"])
        assert document["status"] == "complete"
        assert document["corpus_version"] == fingerprint
        assert document["synced_at"]

    def test_in_progress_is_written_before_the_bucket_changes(self, aws, corpus):
        seen = {}

        def record(**kwargs):
            seen["provenance"] = _provenance(aws["ssm"])
            return {"ingestionJob": {"ingestionJobId": "JOB1"}}

        aws["bedrock-agent"].start_ingestion_job.side_effect = record
        real_put = aws["s3"].put_object

        def first_put(**kwargs):
            seen.setdefault("before_first_upload", _provenance(aws["ssm"]))
            return real_put(**kwargs)

        aws["s3"].put_object = first_put

        upload_corpus.load(aws, STACK, corpus)

        assert seen["before_first_upload"]["status"] == "in_progress"
        assert seen["provenance"]["status"] == "in_progress"

    @pytest.mark.parametrize(
        "job",
        [
            _job("FAILED", reasons=["model identifier is invalid"]),
            _job("STOPPED"),
            # COMPLETE alone is not the gate: a job completes with failed documents.
            _job("COMPLETE", failed=2),
            # Nor is the failed count: an oversized file is ignored, reported only as a reason.
            _job(
                "COMPLETE",
                reasons=[
                    "Ignored 1 files as they were larger than service limit of 52428800 bytes"
                ],
            ),
            # A reload of unchanged files reports 0 skipped, so a skipped document is a missing one.
            _job("COMPLETE", skipped=2),
        ],
        ids=[
            "failed",
            "stopped",
            "complete-with-failed-documents",
            "complete-with-ignored-file",
            "complete-with-skipped-documents",
        ],
    )
    def test_a_job_that_did_not_ingest_everything_records_failed(self, aws, corpus, job):
        aws["bedrock-agent"].get_ingestion_job.return_value = job

        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"]) == {
            "status": "failed",
            "corpus_version": None,
            "synced_at": None,
            "knowledge_base_id": "KB12345678",
            "data_source_id": "DS12345678",
        }

    def test_a_failed_reload_invalidates_the_previous_complete(self, aws, corpus):
        """Skipping the write would leave the last success claiming a corpus no longer indexed."""
        upload_corpus.load(aws, STACK, corpus)
        assert _provenance(aws["ssm"])["status"] == "complete"

        (corpus / "rag" / "new.md").write_text("new\n", encoding="utf-8")
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("FAILED")
        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "failed"

    def test_an_interrupted_run_records_failed(self, aws, corpus):
        aws["bedrock-agent"].get_ingestion_job.side_effect = KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "failed"

    def test_a_job_still_running_at_the_timeout_records_failed(self, aws, corpus):
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("IN_PROGRESS")

        with pytest.raises(upload_corpus.LoadFailed, match="still IN_PROGRESS"):
            upload_corpus.load(aws, STACK, corpus, timeout_seconds=0)

        assert _provenance(aws["ssm"])["status"] == "failed"

    def test_the_named_stack_is_the_one_read(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)

        aws["cloudformation"].describe_stacks.assert_called_once_with(StackName=STACK)

    @pytest.mark.parametrize("output", list(_OUTPUTS))
    @pytest.mark.parametrize("value", [None, ""], ids=["absent", "empty"])
    def test_a_stack_missing_any_one_output_is_refused(self, aws, corpus, output, value):
        outputs = {k: v for k, v in _OUTPUTS.items() if k != output}
        if value is not None:
            outputs[output] = value
        aws["cloudformation"] = _describing(outputs)

        with pytest.raises(upload_corpus.LoadFailed, match=f"has no {output} output"):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_a_stack_with_a_content_sync_is_refused(self, aws, corpus):
        # The sync owns that stack's bucket and provenance.
        aws["cloudformation"] = _describing(
            {**_OUTPUTS, "SraSyncLambdaArn": "arn:aws:lambda:us-west-2:111122223333:function:x"}
        )

        with pytest.raises(upload_corpus.LoadFailed, match="content sync"):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_a_stack_without_the_outputs_changes_nothing(self, aws, corpus):
        aws["cloudformation"] = _describing({"SomethingElse": "x"})

        with pytest.raises(upload_corpus.LoadFailed, match="SraKnowledgeBaseId"):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_a_refused_provenance_write_stops_the_run_before_the_bucket_changes(self, aws, corpus):
        # Without ssm:PutParameter the outcome could not be recorded either, so nothing is changed.
        def refuse(**kwargs):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "PutParameter")

        aws["ssm"].put_parameter = refuse

        with pytest.raises(ClientError):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        aws["bedrock-agent"].start_ingestion_job.assert_not_called()


class TestTheAgentReadsWhatTheScriptWrites:
    """The two halves of the provenance contract, the script's write and kb_provenance's read."""

    @pytest.fixture(autouse=True)
    def _reading_this_parameter(self, monkeypatch):
        monkeypatch.setenv("SRA_KB_PROVENANCE_PARAMETER", PARAMETER)
        monkeypatch.setenv("SRA_KB_REGION", REGION)
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "KB12345678")
        clear_provenance_cache()
        yield
        clear_provenance_cache()

    def test_a_complete_load_is_reported_as_current(self, aws, corpus):
        fingerprint = upload_corpus.load(aws, STACK, corpus)

        provenance = kb_provenance()

        assert provenance["status"] == "complete"
        assert provenance["corpus_version"] == fingerprint
        assert provenance["age_days"] == 0
        assert provenance["stale"] is False

    def test_a_failed_load_is_not_reported_as_current(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)
        (corpus / "rag" / "sbo.md").write_text("revised outcomes\n", encoding="utf-8")
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("COMPLETE", failed=1)
        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus)

        provenance = kb_provenance()

        assert provenance["status"] == "failed"
        assert provenance["corpus_version"] == "unknown"
        assert provenance["stale"] is None


class TestAReloadChangesOnlyWhatChanged:
    """Withdrawn guidance is removed, unchanged files are left alone, and custom/ is untouched."""

    def test_a_file_a_release_removed_is_deleted(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)
        (corpus / "rag" / "sbo.md").unlink()

        upload_corpus.load(aws, STACK, corpus)

        assert "content/rag/sbo.md" not in _keys(aws["s3"])

    def test_the_customers_own_documents_survive_a_reload(self, aws, corpus):
        aws["s3"].put_object(Bucket=BUCKET, Key="content/custom/our-policy.md", Body=b"ours")
        # And anything else outside the two prefixes, such as a content-sync stack's metadata/.
        aws["s3"].put_object(Bucket=BUCKET, Key="metadata/rag_version.txt", Body=b"v")

        upload_corpus.load(aws, STACK, corpus)

        assert {"content/custom/our-policy.md", "metadata/rag_version.txt"} <= _keys(aws["s3"])

    def test_a_directory_this_release_does_not_have_is_left_alone(self, aws, corpus):
        # A release without strategic/ says nothing about what belongs there, so its prefix is not
        # emptied.
        upload_corpus.load(aws, STACK, corpus)
        for path in (corpus / "strategic").iterdir():
            path.unlink()
        (corpus / "strategic").rmdir()

        upload_corpus.load(aws, STACK, corpus)

        assert "content/strategic/sra-core.md" in _keys(aws["s3"])

    def test_the_fingerprint_counts_what_a_release_without_a_directory_leaves(self, aws, corpus):
        # That prefix is left in the bucket and stays indexed, so it is still part of the corpus.
        first = upload_corpus.load(aws, STACK, corpus)
        for path in (corpus / "strategic").iterdir():
            path.unlink()
        (corpus / "strategic").rmdir()

        assert upload_corpus.load(aws, STACK, corpus) == first

        aws["s3"].delete_object(Bucket=BUCKET, Key="content/strategic/sra-core.md")
        assert upload_corpus.load(aws, STACK, corpus) != first

    def test_a_kept_object_this_script_did_not_upload_is_fingerprinted_by_etag(self, aws, corpus):
        # No recorded sha256 to use, so its ETag stands in, and the fingerprint still moves when
        # the object changes.
        for path in (corpus / "strategic").iterdir():
            path.unlink()
        (corpus / "strategic").rmdir()
        aws["s3"].put_object(Bucket=BUCKET, Key="content/strategic/other.md", Body=b"one")
        first = upload_corpus.load(aws, STACK, corpus)

        aws["s3"].put_object(Bucket=BUCKET, Key="content/strategic/other.md", Body=b"two")

        assert upload_corpus.load(aws, STACK, corpus) != first

    def test_a_corpus_with_no_rag_directory_is_refused(self, aws, tmp_path):
        with pytest.raises(upload_corpus.LoadFailed, match="No corpus"):
            upload_corpus.load(aws, STACK, tmp_path / "corpus")

        assert _provenance(aws["ssm"]) is None

    def test_an_unchanged_file_is_not_uploaded_again(self, aws, corpus):
        # The bucket is versioned and keeps noncurrent versions, so each re-upload keeps a copy.
        upload_corpus.load(aws, STACK, corpus)
        (corpus / "rag" / "sbo.md").write_text("revised outcomes\n", encoding="utf-8")
        puts = []
        real_put = aws["s3"].put_object
        aws["s3"].put_object = lambda **kw: puts.append(kw["Key"]) or real_put(**kw)

        upload_corpus.load(aws, STACK, corpus)

        assert puts == ["content/rag/sbo.md"]

    def test_the_fingerprint_moves_only_with_the_corpus(self, aws, corpus):
        first = upload_corpus.load(aws, STACK, corpus)
        again = upload_corpus.load(aws, STACK, corpus)
        (corpus / "strategic" / "sra-core.md").write_text("core, revised\n", encoding="utf-8")
        changed = upload_corpus.load(aws, STACK, corpus)

        assert first == again
        assert changed != first


class TestEveryBucketCallNamesTheOwner:
    """Each bucket call sends the stack's account as ExpectedBucketOwner.

    Moto doesn't enforce the owner, so these assert that it is sent.
    """

    def test_the_list_head_put_and_delete_calls_carry_the_owner(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)
        stale = next(iter(upload_corpus.CORPUS_PREFIXES.values())) + "withdrawn.md"
        aws["s3"].put_object(Bucket=BUCKET, Key=stale, Body=b"withdrawn")
        changed = next(corpus.rglob("*.md"))
        changed.write_text("changed content")
        s3 = MagicMock(wraps=aws["s3"])
        paginator = MagicMock(wraps=aws["s3"].get_paginator("list_objects_v2"))
        s3.get_paginator.return_value = paginator

        upload_corpus.load({**aws, "s3": s3}, STACK, corpus)

        calls = [*s3.head_object.call_args_list, *s3.put_object.call_args_list]
        calls += [*s3.delete_objects.call_args_list, *paginator.paginate.call_args_list]
        assert s3.head_object.called and s3.put_object.called and paginator.paginate.called
        assert s3.delete_objects.called
        assert {c.kwargs.get("ExpectedBucketOwner") for c in calls} == {ACCOUNT}


class TestARunThatWouldChangeNothing:
    """A re-run over a complete load of the same corpus stops before starting a job."""

    def test_it_starts_no_job_and_leaves_the_record_as_it_was(self, aws, corpus):
        fingerprint = upload_corpus.load(aws, STACK, corpus)
        before = _provenance(aws["ssm"])
        aws["bedrock-agent"].start_ingestion_job.reset_mock()
        s3 = MagicMock(wraps=aws["s3"])

        assert upload_corpus.load({**aws, "s3": s3}, STACK, corpus) == fingerprint

        aws["bedrock-agent"].start_ingestion_job.assert_not_called()
        s3.put_object.assert_not_called()
        s3.delete_objects.assert_not_called()
        assert _provenance(aws["ssm"]) == before

    def test_after_a_failed_load_it_runs_the_job_again(self, aws, corpus):
        # Nothing to upload, but the job is how a re-run recovers, for example once a failed
        # document under content/custom/ is fixed.
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("COMPLETE", failed=1)
        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus)
        aws["bedrock-agent"].get_ingestion_job.return_value = _job()
        aws["bedrock-agent"].start_ingestion_job.reset_mock()

        upload_corpus.load(aws, STACK, corpus)

        aws["bedrock-agent"].start_ingestion_job.assert_called_once()
        assert _provenance(aws["ssm"])["status"] == "complete"

    @pytest.mark.parametrize(
        "recorded",
        [
            {"status": "in_progress"},
            {"corpus_version": "another corpus"},
            {"knowledge_base_id": "a deleted stack's knowledge base"},
            {"data_source_id": "a replaced data source"},
            {"data_source_id": None},
        ],
        ids=[
            "not-complete",
            "another-corpus",
            "another-knowledge-base",
            "another-data-source",
            "no-data-source",
        ],
    )
    def test_a_record_of_anything_else_runs_the_job(self, aws, corpus, recorded):
        upload_corpus.load(aws, STACK, corpus)
        document = {**_provenance(aws["ssm"]), **recorded}
        aws["ssm"].put_parameter(
            Name=PARAMETER, Value=json.dumps(document), Type="String", Overwrite=True
        )
        aws["bedrock-agent"].start_ingestion_job.reset_mock()

        upload_corpus.load(aws, STACK, corpus)

        aws["bedrock-agent"].start_ingestion_job.assert_called_once()

    def test_a_bucket_that_differs_from_the_release_is_still_synced(self, aws, corpus):
        # The record matches, since the fingerprint is the release's, but the bucket does not.
        upload_corpus.load(aws, STACK, corpus)
        aws["s3"].put_object(Bucket=BUCKET, Key="content/rag/stray.md", Body=b"not in the release")
        aws["bedrock-agent"].start_ingestion_job.reset_mock()

        upload_corpus.load(aws, STACK, corpus)

        assert "content/rag/stray.md" not in _keys(aws["s3"])
        aws["bedrock-agent"].start_ingestion_job.assert_called_once()

    def test_a_missing_record_runs_the_job(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)
        aws["ssm"].delete_parameter(Name=PARAMETER)
        aws["bedrock-agent"].start_ingestion_job.reset_mock()

        upload_corpus.load(aws, STACK, corpus)

        aws["bedrock-agent"].start_ingestion_job.assert_called_once()
        assert _provenance(aws["ssm"])["status"] == "complete"

    @pytest.mark.parametrize("value", ["not json", '["a", "list"]'], ids=["not-json", "not-object"])
    def test_an_unreadable_record_runs_the_job(self, aws, corpus, value):
        upload_corpus.load(aws, STACK, corpus)
        aws["ssm"].put_parameter(Name=PARAMETER, Value=value, Type="String", Overwrite=True)
        aws["bedrock-agent"].start_ingestion_job.reset_mock()

        upload_corpus.load(aws, STACK, corpus)

        aws["bedrock-agent"].start_ingestion_job.assert_called_once()

    def test_a_refused_read_stops_the_run_before_anything_changes(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)
        before = _provenance(aws["ssm"])
        ssm = MagicMock(wraps=aws["ssm"])
        ssm.get_parameter.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetParameter"
        )

        with pytest.raises(ClientError):
            upload_corpus.load({**aws, "ssm": ssm}, STACK, corpus)

        ssm.put_parameter.assert_not_called()
        assert _provenance(aws["ssm"]) == before


class TestOnlyTheCorpusIsUploaded:
    """What a customer's checkout can hold besides the corpus."""

    def test_hidden_files_and_directories_are_skipped(self, aws, corpus):
        # Finder writes .DS_Store into any folder a macOS user opens. The knowledge base cannot
        # ingest it, so uploading it would fail every load.
        (corpus / "rag" / ".DS_Store").write_bytes(b"\x00\x01")
        (corpus / "rag" / ".cache").mkdir()
        (corpus / "rag" / ".cache" / "note.md").write_text("not corpus\n", encoding="utf-8")
        # And what Windows Explorer writes, which has no leading dot.
        (corpus / "rag" / "Thumbs.db").write_bytes(b"\x00")
        (corpus / "rag" / "desktop.ini").write_bytes(b"\x00")

        upload_corpus.load(aws, STACK, corpus)

        keys = _keys(aws["s3"])
        assert not any("/." in key for key in keys)
        assert not any(key.lower().endswith(("thumbs.db", "desktop.ini")) for key in keys)

    def test_a_symlink_is_not_followed(self, aws, corpus, tmp_path):
        outside = tmp_path / "outside.md"
        outside.write_text("not corpus\n", encoding="utf-8")
        (corpus / "rag" / "linked.md").symlink_to(outside)

        upload_corpus.load(aws, STACK, corpus)

        assert "content/rag/linked.md" not in _keys(aws["s3"])

    @pytest.mark.parametrize("name", ["diagram.png", "notes.md.orig", "slides.pptx"])
    def test_a_file_the_knowledge_base_cannot_ingest_is_refused_before_anything_changes(
        self, aws, corpus, name
    ):
        # Uploaded, it would fail ingestion and fail every load until the customer found it.
        (corpus / "rag" / name).write_bytes(b"x")

        with pytest.raises(upload_corpus.LoadFailed, match=re.escape(name)):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_a_file_over_the_size_limit_is_refused_before_anything_changes(self, aws, corpus):
        # The knowledge base ignores it without counting it as failed, so the job alone would
        # report a complete load without it.
        with open(corpus / "rag" / "huge.md", "wb") as f:
            f.truncate(upload_corpus.MAX_FILE_BYTES + 1)

        with pytest.raises(upload_corpus.LoadFailed, match="huge.md"):
            upload_corpus.load(aws, STACK, corpus)

        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_a_present_directory_with_nothing_loadable_is_refused(self, aws, corpus):
        # It would otherwise empty its whole prefix and still record a complete load.
        upload_corpus.load(aws, STACK, corpus)
        (corpus / "strategic" / "sra-core.md").unlink()
        (corpus / "strategic" / ".DS_Store").write_bytes(b"\x00")

        with pytest.raises(
            upload_corpus.LoadFailed, match="strategic has no files.*remove the directory"
        ):
            upload_corpus.load(aws, STACK, corpus)

        assert "content/strategic/sra-core.md" in _keys(aws["s3"])
        assert _provenance(aws["ssm"])["status"] == "complete"

    def test_an_empty_rag_directory_is_refused_before_anything_changes(self, aws, corpus):
        # Syncing it would delete the whole corpus and then record a complete load of nothing.
        upload_corpus.load(aws, STACK, corpus)
        for path in sorted((corpus / "rag").rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()

        with pytest.raises(
            upload_corpus.LoadFailed,
            match="rag has no files to load. Restore its files, or pass --corpus-dir",
        ):
            upload_corpus.load(aws, STACK, corpus)

        assert "content/rag/sbo.md" in _keys(aws["s3"])
        assert _provenance(aws["ssm"])["status"] == "complete"


class TestWithdrawnFilesAreDeleted:
    """The delete half of the sync, past the cases a small corpus reaches."""

    def test_more_than_one_batch_of_withdrawn_files_is_deleted(self, aws, corpus):
        # DeleteObjects takes at most 1000 keys a call.
        for i in range(1001):
            aws["s3"].put_object(Bucket=BUCKET, Key=f"content/rag/withdrawn/{i}.md", Body=b"x")
        calls = []
        real_delete = aws["s3"].delete_objects
        aws["s3"].delete_objects = lambda **kw: calls.append(kw) or real_delete(**kw)

        upload_corpus.load(aws, STACK, corpus)

        assert [len(c["Delete"]["Objects"]) for c in calls] == [1000, 1]
        assert not _keys(aws["s3"], "content/rag/withdrawn/")

    def test_a_refused_delete_records_failed(self, aws, corpus):
        aws["s3"].put_object(Bucket=BUCKET, Key="content/rag/withdrawn.md", Body=b"x")
        aws["s3"].delete_objects = lambda **kw: {
            "Errors": [{"Key": "content/rag/withdrawn.md", "Code": "AccessDenied", "Message": "no"}]
        }

        with pytest.raises(upload_corpus.LoadFailed, match="withdrawn.md: AccessDenied"):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "failed"
        aws["bedrock-agent"].start_ingestion_job.assert_not_called()


class TestIngestion:
    """The job the script starts and how it waits for it."""

    def test_the_job_is_started_on_the_stacks_knowledge_base_and_data_source(self, aws, corpus):
        upload_corpus.load(aws, STACK, corpus)

        kwargs = aws["bedrock-agent"].start_ingestion_job.call_args.kwargs
        assert kwargs["knowledgeBaseId"] == "KB12345678"
        assert kwargs["dataSourceId"] == "DS12345678"

    def test_a_job_still_running_is_polled_until_it_ends(self, aws, corpus):
        aws["bedrock-agent"].get_ingestion_job.side_effect = [_job("IN_PROGRESS"), _job()]

        upload_corpus.load(aws, STACK, corpus)

        assert aws["bedrock-agent"].get_ingestion_job.call_count == 2
        assert _provenance(aws["ssm"])["status"] == "complete"

    def test_any_other_refusal_to_start_records_failed(self, aws, corpus):
        refused = ClientError({"Error": {"Code": "AccessDeniedException"}}, "StartIngestionJob")
        aws["bedrock-agent"].start_ingestion_job.side_effect = refused

        with pytest.raises(ClientError):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "failed"

    def test_a_refused_failure_write_leaves_in_progress(self, aws, corpus, capsys):
        # Expired credentials after a long wait refuse both writes. in_progress is what remains,
        # and the agent reports it as unknown rather than as the previous complete.
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("FAILED")
        real_put = aws["ssm"].put_parameter

        def refuse_after_first(**kwargs):
            if json.loads(kwargs["Value"])["status"] != "in_progress":
                raise ClientError({"Error": {"Code": "ExpiredToken"}}, "PutParameter")
            return real_put(**kwargs)

        aws["ssm"].put_parameter = refuse_after_first

        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "in_progress"
        assert "Could not record the failure" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "code", ["ConflictException", "ServiceQuotaExceededException", "ThrottlingException"]
    )
    def test_a_refusal_that_clears_is_retried(self, aws, corpus, code):
        refused = ClientError({"Error": {"Code": code}}, "StartIngestionJob")
        aws["bedrock-agent"].start_ingestion_job.side_effect = [
            refused,
            {"ingestionJob": {"ingestionJobId": "JOB1"}},
        ]

        upload_corpus.load(aws, STACK, corpus)

        assert _provenance(aws["ssm"])["status"] == "complete"

    def test_a_failed_job_without_statistics_reports_the_counts_as_unknown(self, aws, corpus):
        aws["bedrock-agent"].get_ingestion_job.return_value = {
            "ingestionJob": {"ingestionJobId": "JOB1", "status": "FAILED", "failureReasons": []}
        }

        with pytest.raises(upload_corpus.LoadFailed, match="unknown failed and unknown skipped"):
            upload_corpus.load(aws, STACK, corpus)

    def test_a_retry_is_reported_once_per_refusal_code(self, aws, corpus, capsys):
        def refused(code):
            return ClientError({"Error": {"Code": code}}, "StartIngestionJob")

        aws["bedrock-agent"].start_ingestion_job.side_effect = [
            refused("ConflictException"),
            refused("ConflictException"),
            refused("ThrottlingException"),
            {"ingestionJob": {"ingestionJobId": "JOB1"}},
        ]

        upload_corpus.load(aws, STACK, corpus, timeout_seconds=600)

        lines = re.findall(r"\((\w+)\); retrying for up to \d+s\.", capsys.readouterr().out)
        assert lines == ["ConflictException", "ThrottlingException"]

    def test_a_job_that_never_frees_up_records_failed(self, aws, corpus):
        conflict = ClientError({"Error": {"Code": "ConflictException"}}, "StartIngestionJob")
        aws["bedrock-agent"].start_ingestion_job.side_effect = conflict

        with pytest.raises(upload_corpus.LoadFailed, match="still be running"):
            upload_corpus.load(aws, STACK, corpus, timeout_seconds=0)

        assert _provenance(aws["ssm"])["status"] == "failed"

    def test_the_retry_lasts_as_long_as_the_timeout(self, aws, corpus, monkeypatch):
        clock = iter(range(0, 10_000, 15))
        # The script's own reference to time, so nothing else in the process sees this clock.
        monkeypatch.setattr(
            upload_corpus,
            "time",
            SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None),
        )
        conflict = ClientError({"Error": {"Code": "ConflictException"}}, "StartIngestionJob")
        aws["bedrock-agent"].start_ingestion_job.side_effect = conflict

        with pytest.raises(upload_corpus.LoadFailed):
            upload_corpus.load(aws, STACK, corpus, timeout_seconds=600)

        # One attempt per 15s step until the clock reaches 600s.
        assert aws["bedrock-agent"].start_ingestion_job.call_count == 40

    @pytest.mark.parametrize("modelled", ["numberOfDocumentsFailed", "numberOfDocumentsSkipped"])
    def test_a_botocore_without_both_counts_is_refused_before_anything_changes(
        self, aws, corpus, monkeypatch, modelled
    ):
        statistics = MagicMock(members={modelled: object()})
        session = MagicMock()
        session.get_service_model.return_value.shape_for.return_value = statistics
        # The script's own reference, so the rest of the process keeps the real session.
        monkeypatch.setattr(upload_corpus, "get_session", lambda: session)

        with pytest.raises(upload_corpus.LoadFailed, match="does not report both document counts"):
            upload_corpus.load(aws, STACK, corpus)

        session.get_service_model.assert_called_once_with("bedrock-agent")
        session.get_service_model.return_value.shape_for.assert_called_once_with(
            "IngestionJobStatistics"
        )
        aws["cloudformation"].describe_stacks.assert_not_called()
        assert _keys(aws["s3"]) == set()
        assert _provenance(aws["ssm"]) is None

    def test_the_installed_botocore_reports_both_counts(self):
        # The build's own botocore, which is newer than the floor the script declares.
        assert upload_corpus._reports_document_counts() is True

    @pytest.mark.parametrize("missing", ["numberOfDocumentsFailed", "numberOfDocumentsSkipped"])
    def test_a_complete_job_without_a_document_count_records_failed(self, aws, corpus, missing):
        # A response that leaves out a count. An older botocore is refused before this point.
        job = _job()
        del job["ingestionJob"]["statistics"][missing]
        aws["bedrock-agent"].get_ingestion_job.return_value = job

        with pytest.raises(upload_corpus.LoadFailed, match="without a failed or skipped") as e:
            upload_corpus.load(aws, STACK, corpus)

        # The botocore is not at fault here, so the user is sent to the job, not to replace it.
        assert str(e.value) == (
            "Ingestion job JOB1 ended COMPLETE without a failed or skipped document count, so the "
            "load cannot be checked. Check the job in the Bedrock console, then run this again."
        )

        assert _provenance(aws["ssm"])["status"] == "failed"


class TestTheCommandLine:
    """What a customer sees."""

    def test_a_failed_load_exits_non_zero(self, aws, corpus, monkeypatch, capsys):
        aws["bedrock-agent"].get_ingestion_job.return_value = _job("FAILED", reasons=["bad"])
        monkeypatch.setattr(
            upload_corpus.boto3, "Session", lambda region_name: _Session(aws, region_name)
        )

        status = upload_corpus.main(
            ["--stack-name", STACK, "--region", REGION, "--corpus-dir", str(corpus)]
        )

        assert status == 1
        assert "bad" in capsys.readouterr().err

    def test_an_unreadable_corpus_file_exits_non_zero(self, aws, corpus, monkeypatch, capsys):
        monkeypatch.setattr(
            upload_corpus.boto3, "Session", lambda region_name: _Session(aws, region_name)
        )

        def unreadable(self):
            raise PermissionError(f"Permission denied: '{self}'")

        monkeypatch.setattr(upload_corpus.Path, "read_bytes", unreadable)

        status = upload_corpus.main(
            ["--stack-name", STACK, "--region", REGION, "--corpus-dir", str(corpus)]
        )

        assert status == 1
        assert "Load failed: Permission denied" in capsys.readouterr().err

    def test_a_complete_load_exits_zero_and_shows_the_corpus_release(
        self, aws, corpus, monkeypatch, capsys
    ):
        monkeypatch.setattr(
            upload_corpus.boto3, "Session", lambda region_name: _Session(aws, region_name)
        )

        status = upload_corpus.main(
            ["--stack-name", STACK, "--region", REGION, "--corpus-dir", str(corpus)]
        )

        assert status == 0
        assert "2026-07-10 (main)" in capsys.readouterr().out

    def test_the_script_carries_its_license_header(self):
        # The root-level scripts/ directory is outside the license-header sweep, and PEP 723 has no
        # license field, so this header is the only statement of the script's license in the file.
        lines = _SCRIPT.read_text(encoding="utf-8").splitlines()
        assert lines[:2] == [
            "# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.",
            "# SPDX-License-Identifier: Apache-2.0",
        ]

    def test_the_script_declares_its_one_dependency_inline_pinned_at_a_cutoff(self):
        # PEP 723 metadata is what lets `uv run` resolve boto3 for it. This checks for an exact
        # `==` pin and an `exclude-newer`; a check run at publish time, outside this repository,
        # compares both with constraints.txt.
        header = _SCRIPT.read_text(encoding="utf-8").split('"""')[0]
        # The PEP 723 specification's regex.
        block = re.search(
            r"(?m)^# /// (?P<type>[a-zA-Z0-9-]+)$\s(?P<content>(^#(| .*)$\s)+)^# ///$", header
        )
        assert block and block.group("type") == "script"
        metadata = tomllib.loads(re.sub(r"(?m)^# ?", "", block.group("content")))
        [dependency] = metadata["dependencies"]
        assert re.fullmatch(r"boto3==[\d.]+", dependency)
        assert metadata["tool"]["uv"]["exclude-newer"]


class _Session:
    """A boto3.Session that hands out the test's clients."""

    def __init__(self, clients: Dict[str, Any], region_name: str):
        """Hold the clients.

        Args:
            clients: The test's clients, by name.
            region_name: The region asked for, which must be the stack's.
        """
        assert region_name == REGION
        self._clients = clients

    def client(self, name: str) -> Any:
        """Return the test's client for a service.

        Args:
            name: The service.

        Returns:
            The client.
        """
        return self._clients[name]


def test_the_size_limit_matches_the_one_core_enforces() -> None:
    # The script runs standalone and cannot import Core, so it holds its own copy of the limit.
    assert upload_corpus.MAX_FILE_BYTES == MAX_CONTEXT_FILE_BYTES
