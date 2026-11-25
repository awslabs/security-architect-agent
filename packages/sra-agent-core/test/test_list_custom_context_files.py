# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/list_custom_context_files.py.

Pure filesystem work, so no moto or client patching: the tool makes no AWS calls. Covers the
listing contract (name/size/last-modified; empty list for an absent or empty directory), the
type allowlist, and the consistency properties that keep this tool from advertising files
ingest_custom_context refuses.
"""

import os
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from conftest import (
    DEFAULT_GUARDRAIL_ENV,
    PLATFORM_ENV,
    assert_error,
    assert_success,
    confirmed,
    owned_by_another_user,
    posix_only,
)
from moto import mock_aws

from sra_agent_core.tools._context_io import MAX_CONTEXT_FILE_BYTES
from sra_agent_core.tools.ingest_custom_context import ingest_custom_context
from sra_agent_core.tools.list_custom_context_files import list_custom_context_files

# This file's one ingestion call is about whether the lister's paths are accepted, not about the
# gate, so it starts after the customer has approved (see conftest.confirmed).
ingest_confirmed = confirmed(ingest_custom_context)

# test_listed_paths_are_directly_ingestable builds a real (moto) S3 client via ingest_custom_context
# under @patch.dict(os.environ, ..., clear=True). fake_aws_credentials (non-autouse in conftest)
# supplies static credentials at the botocore layer so botocore can sign in a clean CI environment.
pytestmark = pytest.mark.usefixtures("fake_aws_credentials")


def _make_custom_context(tmp_path, *names_and_bodies):
    """Create <tmp>/.sra/custom-context/ with the given files; return the dir path.

    Args:
        tmp_path: pytest tmp_path.
        names_and_bodies: (filename, bytes) pairs to write.

    Returns:
        The custom-context Path.
    """
    d = tmp_path / ".sra" / "custom-context"
    d.mkdir(parents=True)
    for name, body in names_and_bodies:
        (d / name).write_bytes(body)
    return d


class TestListCustomContextFiles:
    """Tests for the list_custom_context_files tool."""

    def test_lists_name_size_and_last_modified(self, tmp_path):
        # The listing contract: name, size, and last-modified timestamp per file.
        _make_custom_context(tmp_path, ("policy.md", b"12345"), ("guide.txt", b"abc"))

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert data["count"] == 2
        by_name = {f["name"]: f for f in data["files"]}
        assert by_name["policy.md"]["size_bytes"] == 5
        assert by_name["guide.txt"]["size_bytes"] == 3
        # Timestamps are UTC ISO 8601 and parseable — the update-detection flow compares them
        # to the activity log.
        for entry in data["files"]:
            parsed = datetime.fromisoformat(entry["last_modified"])
            assert parsed.tzinfo is not None
            assert parsed.tzinfo.utcoffset(parsed) == timezone.utc.utcoffset(None)

    def test_absent_directory_returns_empty_list_not_error(self, tmp_path):
        # An absent directory returns an empty list, not an error: the agent calls this at
        # session start before knowing whether the customer staged anything.
        (tmp_path / ".sra").mkdir()

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert data["files"] == []
        assert data["count"] == 0
        assert data["skipped"] == []
        assert data["directory"].endswith("custom-context")

    def test_empty_directory_returns_empty_list(self, tmp_path):
        _make_custom_context(tmp_path)  # exists, no files

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert data["files"] == []
        assert data["count"] == 0

    def test_a_file_larger_than_the_index_limit_is_skipped_not_listed(self, tmp_path):
        d = _make_custom_context(tmp_path, ("edge.pdf", b""), ("big.pdf", b""))
        sizes = {"edge.pdf": MAX_CONTEXT_FILE_BYTES, "big.pdf": MAX_CONTEXT_FILE_BYTES + 1}
        for name, size in sizes.items():
            with open(d / name, "r+b") as handle:
                handle.truncate(size)

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert [f["name"] for f in data["files"]] == ["edge.pdf"]
        assert [s["name"] for s in data["skipped"]] == ["big.pdf"]
        assert "larger than the 50 MiB" in data["skipped"][0]["reason"]

    def test_unsupported_types_are_skipped_not_listed(self, tmp_path):
        # Unsupported types appear under `skipped` with a reason, so the agent can tell the
        # customer rather than silently omit them.
        _make_custom_context(tmp_path, ("ok.md", b"m"), ("binary.exe", b"x"), ("photo.png", b"p"))

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert [f["name"] for f in data["files"]] == ["ok.md"]
        assert data["skipped_count"] == 2
        reasons = " ".join(s["reason"] for s in data["skipped"])
        assert "unsupported file type" in reasons
        assert {s["name"] for s in data["skipped"]} == {"binary.exe", "photo.png"}

    def test_supported_types_are_matched_case_insensitively(self, tmp_path):
        _make_custom_context(
            tmp_path, ("a.PDF", b"p"), ("b.Md", b"m"), ("c.TXT", b"t"), ("d.JSON", b"{}")
        )

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert data["count"] == 4
        assert data["skipped_count"] == 0

    def test_discovers_files_in_subdirectories(self, tmp_path):
        # The scan must recurse: ingest_custom_context keys nested files by their sandbox-relative
        # path (so nested files do not collide), and a top-level-only listing would leave them
        # permanently undiscoverable through the ingestion flow.
        cc = _make_custom_context(tmp_path, ("top.md", b"t"))
        (cc / "policies" / "deep").mkdir(parents=True)
        (cc / "policies" / "iam.md").write_bytes(b"i")
        (cc / "policies" / "deep" / "runbook.pdf").write_bytes(b"r")

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        # Names are sandbox-relative posix paths, matching how the uploader derives S3 keys.
        assert [f["name"] for f in data["files"]] == [
            "policies/deep/runbook.pdf",
            "policies/iam.md",
            "top.md",
        ]

    def test_symlink_escaping_sandbox_is_not_listed(self, tmp_path):
        # The uploader rejects a symlink whose target is outside the sandbox. The lister must not
        # advertise it either, or the customer could confirm ingestion of a file that is then
        # refused — and the listing would leak that an outside path exists.
        cc = _make_custom_context(tmp_path, ("ok.md", b"ok"))
        secret = tmp_path / "outside_secret.md"
        secret.write_bytes(b"sensitive")
        (cc / "link.md").symlink_to(secret)

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert [f["name"] for f in data["files"]] == ["ok.md"]
        assert data["skipped"] == []  # not listed at all, not merely flagged

    def test_in_sandbox_symlink_and_target_are_listed_once(self, tmp_path):
        # A symlink inside the sandbox pointing at another in-sandbox file resolves to the same
        # path as its target, so the two occurrences in the walk collapse to one entry. Listing it
        # twice would show the customer the same document under two names and, since the uploader
        # dedups the same way, make the confirmed count disagree with what ingestion acts on.
        cc = _make_custom_context(tmp_path, ("policy.md", b"body"))
        (cc / "alias.md").symlink_to(cc / "policy.md")  # both link and target in the sandbox

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        # One entry, under the resolved target's name — not two (policy.md and alias.md).
        assert data["count"] == 1
        assert [f["name"] for f in data["files"]] == ["policy.md"]
        assert data["skipped"] == []

    def test_directories_are_not_listed_as_files(self, tmp_path):
        cc = _make_custom_context(tmp_path, ("real.md", b"r"))
        (cc / "subdir.md").mkdir()  # a directory that looks like a supported file

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert [f["name"] for f in data["files"]] == ["real.md"]

    def test_every_staged_entry_is_listed_with_no_cap(self, tmp_path):
        # The listing is deliberately unbounded: it is what the customer approves before
        # ingestion, so a clipped list would be confirmed as if complete. Both files and skipped
        # are asserted because the response carries no truncation flag either could hide behind.
        _make_custom_context(
            tmp_path,
            *[(f"doc{i:03d}.md", b"x") for i in range(250)],
            *[(f"img{i:03d}.png", b"x") for i in range(250)],
        )

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert data["count"] == 250
        assert data["skipped_count"] == 250
        assert "truncated" not in data
        assert "skipped_truncated" not in data

    def test_invalid_working_directory_returns_validation_error(self, tmp_path):
        result = list_custom_context_files(working_directory=str(tmp_path / "does-not-exist"))
        assert_error(result, "validation")

    def test_unreadable_file_is_reported_as_skipped(self, tmp_path):
        # A file that cannot be stat'd is reported rather than silently dropped, so the customer
        # is not left wondering why a file they can see is missing from the list.
        _make_custom_context(tmp_path, ("ok.md", b"ok"), ("broken.md", b"b"))

        real_stat = type(tmp_path).stat

        def flaky_stat(self, *args, **kwargs):
            if self.name == "broken.md":
                raise OSError("permission denied")
            return real_stat(self, *args, **kwargs)

        with patch.object(type(tmp_path), "stat", flaky_stat):
            data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        assert [f["name"] for f in data["files"]] == ["ok.md"]
        assert data["skipped_count"] == 1
        assert "cannot be read" in data["skipped"][0]["reason"]

    def test_symlink_cycle_is_skipped_rather_than_ending_the_listing(self, tmp_path):
        # resolve() raises RuntimeError("Symlink loop from ...") on a cycle, NOT an OSError, so a
        # guard catching only OSError let one staged bad link take the whole listing down with it.
        # The cycle is walked as an ordinary entry, so this needs no unusual permissions to hit.
        cc = _make_custom_context(tmp_path, ("ok.md", b"ok"))
        (cc / "loop-a.md").symlink_to(cc / "loop-b.md")
        (cc / "loop-b.md").symlink_to(cc / "loop-a.md")

        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        # The good file is still listed and the cycle is reported, not raised.
        assert [f["name"] for f in data["files"]] == ["ok.md"]
        assert data["skipped_count"] == 2  # both legs of the cycle
        assert all("cannot be read" in entry["reason"] for entry in data["skipped"])

    def test_unreadable_subdirectory_is_reported_not_silently_omitted(self, tmp_path):
        # rglob's traversal swallows every OSError (Path.walk with no on_error, plus the wildcard
        # selector's own except OSError), so an unreadable subdirectory used to drop the files under
        # it from the listing with nothing said. This listing is what the customer confirms before
        # ingestion, so a silently short list is confirmed as if complete -- the one outcome this
        # tool must not produce. The walk reports the directory under `skipped` instead.
        cc = _make_custom_context(tmp_path, ("ok.md", b"ok"))
        locked = cc / "locked"
        locked.mkdir()
        (locked / "hidden.md").write_bytes(b"unreachable")

        import os

        real_walk = os.walk

        def failing_walk(top, *args, onerror=None, **kwargs):
            # Stand in for EACCES on the subdirectory: os.walk hands scandir failures to onerror and
            # continues, which is exactly the path that used to lose the files underneath.
            for dirpath, dirnames, filenames in real_walk(top, *args, onerror=onerror, **kwargs):
                if str(dirpath).endswith("locked"):
                    if onerror is not None:
                        onerror(PermissionError(13, "Permission denied", str(dirpath)))
                    continue
                yield dirpath, dirnames, filenames

        with patch("sra_agent_core.tools.list_custom_context_files.os.walk", failing_walk):
            data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))

        # hidden.md is genuinely not listed -- it could not be read -- but the directory that hid it
        # is named, so the customer is not shown a list that looks complete.
        assert [f["name"] for f in data["files"]] == ["ok.md"]
        reasons = {entry["name"]: entry["reason"] for entry in data["skipped"]}
        assert "locked" in reasons
        assert "cannot be read" in reasons["locked"]

    @mock_aws
    @patch.dict(
        "os.environ",
        {
            **PLATFORM_ENV,
            "SRA_CONTENT_BUCKET": "test-bucket",
            "SRA_KNOWLEDGE_BASE_ID": "kb-123",
            "SRA_KB_DATA_SOURCE_ID": "ds-456",
            "SRA_KB_REGION": "us-east-1",
            **DEFAULT_GUARDRAIL_ENV,
        },
        clear=True,
    )
    def test_listed_paths_are_directly_ingestable(self, tmp_path):
        # The ingestion flow end to end: discovery hands paths to ingest_custom_context. Those
        # paths must be usable verbatim, with no reconstruction by the agent — including nested.
        cc = _make_custom_context(tmp_path, ("policy.md", b"body"))
        (cc / "sub").mkdir()
        (cc / "sub" / "runbook.pdf").write_bytes(b"pdf")

        listed = assert_success(list_custom_context_files(working_directory=str(tmp_path)))
        paths = [f["path"] for f in listed["files"]]

        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        bedrock = MagicMock()
        bedrock.start_ingestion_job.return_value = {
            "ingestionJob": {"ingestionJobId": "job-1", "status": "STARTING"}
        }

        def factory(service, *args, **kwargs):
            return s3 if service == "s3" else bedrock

        with patch("sra_agent_core.helpers.client.boto3.client", side_effect=factory):
            ingested = assert_success(
                ingest_confirmed(files=paths, working_directory=str(tmp_path))
            )

        # Every discovered file uploaded; none rejected as out-of-sandbox or unsupported.
        assert ingested["uploaded_count"] == 2
        assert ingested["rejected_count"] == 0
        keys = {obj["Key"] for obj in s3.list_objects_v2(Bucket="test-bucket")["Contents"]}
        assert keys == {"content/custom/policy.md", "content/custom/sub/runbook.pdf"}


class TestALinkedStagingFolder:
    """A .sra/custom-context that is a link would make wherever it points the sandbox."""

    @staticmethod
    def _linked(tmp_path):
        home = tmp_path / "home"
        (home / ".aws").mkdir(parents=True)
        (home / ".aws" / "credentials.md").write_text("secret", encoding="utf-8")
        (tmp_path / ".sra").mkdir()
        (tmp_path / ".sra" / "custom-context").symlink_to(home, target_is_directory=True)

    def test_the_listing_is_refused(self, tmp_path):
        self._linked(tmp_path)
        result = list_custom_context_files(working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "custom-context" in result["message"]

    @patch.dict(
        "os.environ",
        {
            **PLATFORM_ENV,
            "SRA_CONTENT_BUCKET": "test-bucket",
            "SRA_KNOWLEDGE_BASE_ID": "kb-123",
            "SRA_KB_DATA_SOURCE_ID": "ds-456",
            "SRA_KB_REGION": "us-east-1",
            **DEFAULT_GUARDRAIL_ENV,
        },
        clear=True,
    )
    def test_the_upload_is_refused_before_any_aws_call(self, tmp_path):
        self._linked(tmp_path)
        with patch("sra_agent_core.helpers.client.boto3.client") as client:
            result = ingest_confirmed(
                files=[".sra/custom-context/.aws/credentials.md"],
                working_directory=str(tmp_path),
            )
        assert result["status"] == "error"
        assert "custom-context" in result["message"]
        client.assert_not_called()


_UPLOAD_ENV = {
    **PLATFORM_ENV,
    "SRA_CONTENT_BUCKET": "test-bucket",
    "SRA_KNOWLEDGE_BASE_ID": "kb-123",
    "SRA_KB_DATA_SOURCE_ID": "ds-456",
    "SRA_KB_REGION": "us-east-1",
    **DEFAULT_GUARDRAIL_ENV,
}


class TestAStagingFolderOrFileAnotherUserOwns:
    """Whoever owns .sra/, custom-context/ or a staged file decides what an upload carries."""

    @staticmethod
    def _staged(tmp_path):
        cc = tmp_path / ".sra" / "custom-context"
        cc.mkdir(parents=True)
        (cc / "policy.md").write_text("body", encoding="utf-8")
        return cc

    @posix_only("the owner checks run on POSIX only")
    @pytest.mark.parametrize("owned", [".sra", ".sra/custom-context"])
    def test_the_listing_is_refused(self, tmp_path, owned):
        self._staged(tmp_path)
        with patch("os.fstat", side_effect=owned_by_another_user(tmp_path / owned)):
            result = list_custom_context_files(working_directory=str(tmp_path))
        assert_error(result, "validation")
        assert f"refusing to read \x02{tmp_path / owned}\x03: it is a directory owned by uid" in (
            result["message"]
        )

    @posix_only("the owner checks run on POSIX only")
    @pytest.mark.parametrize("owned", [".sra", ".sra/custom-context"])
    @patch.dict("os.environ", _UPLOAD_ENV, clear=True)
    def test_the_upload_is_refused_before_any_aws_call(self, tmp_path, owned):
        self._staged(tmp_path)
        with (
            patch("sra_agent_core.helpers.client.boto3.client") as client,
            patch("os.fstat", side_effect=owned_by_another_user(tmp_path / owned)),
        ):
            result = ingest_confirmed(files=["policy.md"], working_directory=str(tmp_path))
        assert_error(result, "validation")
        assert f"refusing to read \x02{tmp_path / owned}\x03: it is a directory owned by uid" in (
            result["message"]
        )
        client.assert_not_called()

    @posix_only("the owner checks run on POSIX only")
    def test_a_staged_file_another_user_owns_is_skipped(self, tmp_path):
        cc = self._staged(tmp_path)
        (cc / "theirs.md").write_text("planted", encoding="utf-8")
        with patch("os.fstat", side_effect=owned_by_another_user(cc / "theirs.md")):
            data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))
        assert [f["name"] for f in data["files"]] == ["policy.md"]
        assert [s["name"] for s in data["skipped"]] == ["theirs.md"]
        assert "it is a regular file owned by uid" in data["skipped"][0]["reason"]

    @posix_only("the link-count check runs on POSIX only")
    def test_a_staged_second_hard_link_is_skipped(self, tmp_path):
        cc = self._staged(tmp_path)
        private = tmp_path / "private.md"
        private.write_text("secret", encoding="utf-8")
        os.link(private, cc / "linked.md")
        data = assert_success(list_custom_context_files(working_directory=str(tmp_path)))
        assert [f["name"] for f in data["files"]] == ["policy.md"]
        assert [s["name"] for s in data["skipped"]] == ["linked.md"]
        assert "it has 2 hard links" in data["skipped"][0]["reason"]
