# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/list_ingested_context.py.

Happy paths use moto (@mock_aws) so they validate against real S3 API shapes.
@patch is reserved for error injection and validation-error paths.
"""

from unittest.mock import MagicMock, patch

import boto3
from botocore.exceptions import ClientError
from conftest import assert_error, assert_success, make_error_paginator_client
from moto import mock_aws

from sra_agent_core.tools.list_ingested_context import list_ingested_context


class TestListIngestedContext:
    """Tests for the list_ingested_context tool function."""

    @mock_aws
    def test_success_returns_document_names(self):
        # Set up S3 bucket with multiple objects under the "content/custom/" prefix,
        # including a nested subdirectory.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        s3.put_object(
            Bucket="test-bucket", Key="content/custom/security-policy.pdf", Body=b"content"
        )
        s3.put_object(
            Bucket="test-bucket", Key="content/custom/compliance-report.md", Body=b"content"
        )
        s3.put_object(
            Bucket="test-bucket", Key="content/custom/subdir/nested-doc.txt", Body=b"content"
        )

        # Call the function with explicit bucket and region.
        result = list_ingested_context(bucket_name="test-bucket", region="us-east-1")

        # Verify all three documents are returned with relative paths, not truncated.
        data = assert_success(result)
        assert data["count"] == 3
        assert data["truncated"] is False
        assert "security-policy.pdf" in data["documents"]
        assert "compliance-report.md" in data["documents"]
        assert "subdir/nested-doc.txt" in data["documents"]

    @mock_aws
    def test_only_lists_custom_prefix(self):
        # Create a bucket with objects under different prefixes.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        s3.put_object(Bucket="test-bucket", Key="content/custom/my-doc.md", Body=b"content")
        s3.put_object(Bucket="test-bucket", Key="content/rag/sra-doc.md", Body=b"content")
        s3.put_object(Bucket="test-bucket", Key="content/strategic/guide.md", Body=b"content")

        # Call the function; only "content/custom/" prefix objects should be listed.
        result = list_ingested_context(bucket_name="test-bucket", region="us-east-1")

        # Verify only the document under "content/custom/" is returned, ignoring other prefixes.
        data = assert_success(result)
        assert data["count"] == 1
        assert data["documents"] == ["my-doc.md"]

    @mock_aws
    def test_empty_bucket_returns_no_documents(self):
        # Create a bucket with no objects.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="empty-bucket")

        # Call against the empty bucket; the paginator yields a page with no Contents.
        result = list_ingested_context(bucket_name="empty-bucket", region="us-east-1")

        # Verify an empty, non-truncated listing rather than an error.
        data = assert_success(result)
        assert data["count"] == 0
        assert data["documents"] == []
        assert data["truncated"] is False

    @mock_aws
    def test_excludes_folder_marker_key(self):
        # The S3 console's "create folder" writes a zero-byte object whose key is
        # the prefix itself ("content/custom/"). After stripping the prefix that key
        # becomes "", which the `if relative:` guard skips. Put one alongside real
        # docs and confirm it's excluded.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        s3.put_object(Bucket="test-bucket", Key="content/custom/", Body=b"")
        s3.put_object(Bucket="test-bucket", Key="content/custom/real-doc.md", Body=b"content")

        # Assert S3 actually returns the marker key, so this test
        # genuinely exercises the `if relative:` false branch rather than passing
        # because the mock normalized the zero-byte prefix key away.
        raw_keys = [obj["Key"] for obj in s3.list_objects_v2(Bucket="test-bucket")["Contents"]]
        assert "content/custom/" in raw_keys

        result = list_ingested_context(bucket_name="test-bucket", region="us-east-1")

        # The folder marker is dropped; only the real document remains.
        data = assert_success(result)
        assert data["count"] == 1
        assert data["documents"] == ["real-doc.md"]
        assert "" not in data["documents"]

    @mock_aws
    @patch.dict("os.environ", {"SRA_CONTENT_BUCKET": "env-bucket", "AWS_REGION": "us-east-1"})
    def test_env_var_provides_bucket(self):
        # Set up S3 bucket using the name from the environment variable.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="env-bucket")
        s3.put_object(Bucket="env-bucket", Key="content/custom/doc.md", Body=b"content")

        # Call without explicit bucket_name; should fall back to SRA_CONTENT_BUCKET env var.
        result = list_ingested_context()

        # Verify the function successfully resolved the bucket from the environment.
        data = assert_success(result)
        assert data["count"] == 1
        assert data["documents"] == ["doc.md"]

    @patch.dict("os.environ", {"SRA_CONTENT_BUCKET": "env-bucket", "AWS_REGION": "us-east-1"})
    def test_the_listing_names_the_callers_account_as_the_bucket_owner(self):
        # Moto does not enforce ExpectedBucketOwner, so assert that it is sent.
        paginator = MagicMock()
        paginator.paginate.return_value = [{"Contents": []}]
        s3 = MagicMock()
        s3.get_paginator.return_value = paginator
        sts = MagicMock()
        sts.get_caller_identity.return_value = {"Account": "123456789012"}

        def factory(service, *args, **kwargs):
            return {"s3": s3, "sts": sts}[service]

        with patch("sra_agent_core.helpers.client.boto3.client", side_effect=factory):
            assert_success(list_ingested_context())

        assert paginator.paginate.call_args.kwargs["ExpectedBucketOwner"] == "123456789012"

    @mock_aws
    @patch.dict("os.environ", {"SRA_CONTENT_BUCKET": "test-bucket", "AWS_REGION": "us-east-1"})
    def test_every_listing_request_carries_the_bucket_owner_header(self):
        # Moto does not enforce the owner, so read the header off each request as it is signed.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        s3.put_object(Bucket="test-bucket", Key="content/custom/doc.md", Body=b"content")
        sts = boto3.client("sts", region_name="us-east-1")
        owners = []
        s3.meta.events.register(
            "before-sign.s3",
            lambda request, **_: owners.append(request.headers.get("x-amz-expected-bucket-owner")),
        )

        def factory(service, *args, **kwargs):
            return {"s3": s3, "sts": sts}[service]

        with patch("sra_agent_core.helpers.client.boto3.client", side_effect=factory):
            assert assert_success(list_ingested_context())["documents"] == ["doc.md"]

        assert owners and set(owners) == {"123456789012"}

    @patch.dict("os.environ", {"SRA_CONTENT_BUCKET": "env-bucket", "AWS_REGION": "us-east-1"})
    def test_an_unresolvable_bucket_owner_stops_the_listing(self):
        s3, sts = MagicMock(), MagicMock()
        sts.get_caller_identity.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User: arn:aws:sts::111122223333:assumed-role/R/s is not authorized",
                }
            },
            "GetCallerIdentity",
        )

        def factory(service, *args, **kwargs):
            return {"s3": s3, "sts": sts}[service]

        with patch("sra_agent_core.helpers.client.boto3.client", side_effect=factory):
            result = list_ingested_context()

        assert_error(result, "access_denied")
        assert "arn:" not in result["message"]
        s3.get_paginator.assert_not_called()

    @mock_aws
    def test_a_bucket_other_than_the_configured_one_is_refused(self):
        # The model supplies bucket_name, so injected text must not be able to point the listing at
        # an attacker's bucket, where the request would show up in the attacker's access logs.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="other-bucket")
        with patch.dict("os.environ", {"SRA_CONTENT_BUCKET": "configured-bucket"}):
            result = list_ingested_context(bucket_name="other-bucket", region="us-east-1")
        assert result["status"] == "error" and result["error_type"] == "validation"
        assert "is not the one this server is configured for" in result["message"]

    @mock_aws
    def test_an_explicit_bucket_is_used_when_none_is_configured(self):
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="explicit-bucket")
        s3.put_object(Bucket="explicit-bucket", Key="content/custom/doc.md", Body=b"content")
        with patch.dict("os.environ", {}, clear=False) as environment:
            environment.pop("SRA_CONTENT_BUCKET", None)
            result = list_ingested_context(bucket_name="explicit-bucket", region="us-east-1")
        assert assert_success(result)["count"] == 1

    @mock_aws
    def test_truncates_at_max_items(self):
        # Create more objects than max_items allows.
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")
        for i in range(5):
            s3.put_object(Bucket="test-bucket", Key=f"content/custom/doc-{i}.md", Body=b"content")

        # Call with max_items=3 to force truncation.
        result = list_ingested_context(bucket_name="test-bucket", region="us-east-1", max_items=3)

        data = assert_success(result)
        assert data["count"] == 3
        assert data["truncated"] is True

    @patch.dict("os.environ", {}, clear=True)
    def test_missing_bucket_returns_validation_error(self):
        # Call without explicit bucket_name and no environment variable set.
        result = list_ingested_context()

        # Verify a validation error is returned when no bucket can be resolved.
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "SRA_CONTENT_BUCKET" in result["message"]

    @patch.dict(
        "os.environ", {"SRA_CONTENT_BUCKET": "test-bucket", "AWS_REGION": "", "SRA_KB_REGION": ""}
    )
    def test_missing_region_returns_validation_error(self):
        # Call without explicit region and no AWS_REGION environment variable set.
        result = list_ingested_context()

        # Verify a validation error is returned when no region can be resolved.
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "region" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied_returns_error(self, mock_boto3_client):
        # Configure the mock to simulate an AccessDeniedException when paginating.
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListObjectsV2"
        )

        # Call the function with a bucket that raises an access denied error.
        result = list_ingested_context(bucket_name="test-bucket", region="us-east-1")

        # Verify the error is correctly classified as an access_denied error.
        assert_error(result, "access_denied")
        # sanitized_error keeps the caller-safe half of safe_call's message — the operation and AWS
        # code, so the agent knows which call and error it hit and "for this operation" has a
        # referent — while dropping the raw tail that can embed caller/resource ARNs or endpoints.
        assert "access was denied" in result["message"]
        assert "s3.list_objects_v2" in result["message"]
        assert "AccessDeniedException" in result["message"]
        # The raw bracketed "[region]: [Code] <aws text>" form (the ARN-bearing part) is gone.
        assert "[AccessDeniedException]" not in result["message"]
